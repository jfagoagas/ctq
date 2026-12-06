package tui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/jfagoagas/ctq/internal/ct"
)

func makeDER(t *testing.T, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xc0ffee),
		Subject:      pkix.Name{CommonName: "Test CA"},
		DNSNames:     names,
		NotBefore:    now.AddDate(0, -1, 0),
		NotAfter:     now.AddDate(0, 2, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// inspectCall is what the TUI asked its backend for.
type inspectCall struct {
	ref string
	der []byte
}

// certModel is a test model whose backend serves one certificate: remote stands
// in for what crt.sh would return for any reference. A row's own DER wins over it.
func certModel(t *testing.T, remote []byte, fail error) (*Model, *[]inspectCall) {
	t.Helper()
	m := newTestModel(t)
	calls := &[]inspectCall{}
	m.opts.Backend.Inspect = func(_ context.Context, ref string, der []byte, _ io.Writer) (ct.Details, error) {
		*calls = append(*calls, inspectCall{ref, der})
		if fail != nil {
			return ct.Details{}, fail
		}
		if der == nil {
			der = remote
		}
		return ct.Inspect(der)
	}
	return m, calls
}

// deliver runs the command a key press returned and feeds its message back.
func deliver(t *testing.T, m *Model, cmd tea.Cmd) {
	t.Helper()
	if cmd == nil {
		t.Fatal("no command returned")
	}
	m.Update(cmd())
}

func plainView(m *Model) string { return ansi.Strip(m.render()) }

func TestCertViewFromHistory(t *testing.T) {
	der := makeDER(t, "api.example.com", "www.example.com", "cdn.other.net")
	m, calls := certModel(t, der, nil)
	// History only has the names in scope. The view must show the third one too.
	loadHistory(m, cert("42", "CN=Test CA", now.AddDate(0, 2, 0), "api.example.com", "www.example.com"))

	if !strings.Contains(plainView(m), "c certificate") {
		t.Error("the help line should advertise c on the History tab")
	}
	_, cmd := m.Update(key("c"))
	if !m.cert.open || !m.cert.loading || !strings.Contains(plainView(m), "Loading the certificate") {
		t.Fatalf("open=%v loading=%v, want the loading state:\n%s", m.cert.open, m.cert.loading, plainView(m))
	}
	deliver(t, m, cmd)

	if len(*calls) != 1 || (*calls)[0].ref != "42" || (*calls)[0].der != nil {
		t.Fatalf("backend calls = %+v, want one download of crt.sh id 42", *calls)
	}
	view := plainView(m)
	for _, want := range []string{
		"Certificate", "api.example.com, www.example.com", // the box title
		"subject        CN=Test CA",
		"serial         c0ffee",
		"public key     ECDSA P-256",
		"dns names      api.example.com",
		"3 total        www.example.com",
		"2 in scope     cdn.other.net",
		"crt.sh         https://crt.sh/?id=42",
		"y copy PEM",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("view is missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "History") {
		t.Errorf("the certificate view should replace the tabs:\n%s", view)
	}

	// y copies the PEM, and it decodes back to the same certificate.
	_, cmd = m.Update(key("y"))
	pemText := clipboardOf(t, m, cmd)
	if back, err := ct.DecodeCertificate([]byte(pemText)); err != nil || string(back) != string(der) {
		t.Errorf("copied %q, want the certificate's PEM (err %v)", pemText, err)
	}

	m.Update(key("esc"))
	if m.cert.open || !strings.Contains(plainView(m), "History") {
		t.Error("esc should go back to the table")
	}
	// Opening it again is free: the parsed certificate is kept.
	if _, cmd := m.Update(key("c")); cmd != nil || !m.cert.loaded || len(*calls) != 1 {
		t.Errorf("reopen: cmd %v, loaded %v, %d backend calls; want it from the cache", cmd != nil, m.cert.loaded, len(*calls))
	}
	m.Update(key("c"))
	if m.cert.open {
		t.Error("c should close the view too")
	}
}

func TestCertViewFromLive(t *testing.T) {
	der := makeDER(t, "new.example.com")
	m, calls := certModel(t, nil, nil)
	live := cert("ab", "CN=Test CA", now, "new.example.com")
	live.Source = "Argon" // the watcher names the log, not an aggregator
	m.Update(matchMsg{gen: m.watchGen, match: ct.Match{Log: "Argon", Index: 9, Certificate: live, DER: der}})
	m.Update(key("2"))
	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)

	if len(*calls) != 1 || string((*calls)[0].der) != string(der) {
		t.Fatalf("backend calls = %+v, want the match's own DER", *calls)
	}
	view := plainView(m)
	if !strings.Contains(view, "dns names      new.example.com") {
		t.Errorf("view:\n%s", view)
	}
	// A live row has no crt.sh id, and a single name needs no count.
	if strings.Contains(view, "crt.sh  ") || strings.Contains(view, "1 total") {
		t.Errorf("view shows a crt.sh link or a count it shouldn't:\n%s", view)
	}
}

func TestCertViewCertSpotterUsesFingerprint(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	m, calls := certModel(t, makeDER(t, "a.example.com"), nil)
	withHash := cert("111", "CN=Test CA", now, "a.example.com")
	withHash.Source, withHash.SHA256 = "certspotter", sha
	without := cert("222", "CN=Test CA", now.AddDate(0, 0, -1), "b.example.com")
	without.Source = "certspotter"
	loadHistory(m, withHash, without)

	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)
	if len(*calls) != 1 || (*calls)[0].ref != sha || !strings.Contains(plainView(m), "https://crt.sh/?q="+sha) {
		t.Errorf("calls %+v, want a download by fingerprint and a link to it:\n%s", *calls, plainView(m))
	}

	// No fingerprint, no way to ask crt.sh: say so instead of spinning.
	m.Update(key("esc"))
	m.Update(key("down"))
	_, cmd = m.Update(key("c"))
	if cmd != nil || len(*calls) != 1 || !strings.Contains(plainView(m), "this row has no certificate to load") {
		t.Errorf("cmd %v, %d calls, view:\n%s", cmd != nil, len(*calls), plainView(m))
	}
}

func TestCertViewError(t *testing.T) {
	m, calls := certModel(t, nil, errors.New("crt.sh: giving up after 3 attempts: HTTP 502 from https://crt.sh/"))
	loadHistory(m, cert("42", "CN=Test CA", now, "api.example.com"))
	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)

	view := plainView(m)
	if !strings.Contains(view, "error          crt.sh: giving up after 3 attempts: HTTP 502") || !strings.Contains(view, "https://crt.sh/?id=42") {
		t.Errorf("the view should show the error and where to look instead:\n%s", view)
	}
	// The failure is in the Sources tab as well, and y has nothing to copy.
	if _, cmd := m.Update(key("y")); cmd != nil {
		t.Error("y copied something from a failed view")
	}
	m.Update(key("esc"))
	m.Update(key("5"))
	if !strings.Contains(plainView(m), "HTTP 502") {
		t.Errorf("the Sources tab should log the failure:\n%s", plainView(m))
	}
	// A failure isn't cached: the next c tries again.
	m.Update(key("1"))
	if _, cmd := m.Update(key("c")); cmd == nil || len(*calls) != 1 {
		t.Errorf("retry: cmd %v, %d calls so far", cmd != nil, len(*calls))
	}
}

// A slow download must not land in the certificate opened after it.
func TestCertViewDropsStaleResult(t *testing.T) {
	m, _ := certModel(t, makeDER(t, "old.example.com"), nil)
	loadHistory(m,
		cert("1", "CN=Test CA", now, "old.example.com"),
		cert("2", "CN=Test CA", now.AddDate(0, 0, -1), "other.example.com"))

	_, slow := m.Update(key("c"))
	m.Update(key("esc"))
	m.Update(key("down"))
	m.Update(key("c"))
	deliver(t, m, slow)

	if !m.cert.loading || m.cert.loaded {
		t.Errorf("loading=%v loaded=%v: the first certificate's result reached the second view", m.cert.loading, m.cert.loaded)
	}
	// It was still a good download, so it is kept for when that row is opened again.
	if _, ok := m.certCache["h/crtsh/1"]; !ok {
		t.Errorf("cache = %v, want the first certificate in it", m.certCache)
	}

	// A result that arrives after the view closed changes nothing either.
	m.Update(key("esc"))
	deliver(t, m, slow)
	if m.cert.open {
		t.Error("a late result reopened the view")
	}
}

func TestCertViewScrolls(t *testing.T) {
	names := make([]string, 60)
	for i := range names {
		names[i] = fmt.Sprintf("host%02d.example.com", i)
	}
	m, _ := certModel(t, makeDER(t, names...), nil)
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	loadHistory(m, cert("42", "CN=Test CA", now, names[0]))
	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)

	rows := m.certRows()
	if len(m.cert.lines) <= rows {
		t.Fatalf("%d lines in %d rows: the test needs a certificate taller than the view", len(m.cert.lines), rows)
	}
	last := len(m.cert.lines) - rows
	if view := plainView(m); !strings.Contains(view, "subject") || strings.Contains(view, "host59") {
		t.Errorf("should start at the top:\n%s", view)
	}
	if !strings.Contains(plainView(m), fmt.Sprintf("1-%d/%d", rows, len(m.cert.lines))) {
		t.Errorf("the corner should show the position:\n%s", plainView(m))
	}

	for _, step := range []struct {
		keys string
		want int
	}{
		{"up", 0}, // already at the top
		{"down", 1},
		{"j", 2},
		{"k", 1},
		{"space", 1 + rows - 1},
		{"b", 1},
		{"G", last},
		{"down", last}, // already at the end
		{"g", 0},
	} {
		if step.keys == "space" {
			m.Update(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
		} else {
			m.Update(key(step.keys))
		}
		if m.cert.scroll != step.want {
			t.Errorf("after %q: scroll %d, want %d", step.keys, m.cert.scroll, step.want)
		}
	}

	m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	if m.cert.scroll == 0 {
		t.Error("the wheel should scroll the certificate")
	}
	m.Update(key("G"))
	if view := plainView(m); !strings.Contains(view, "host59") || strings.Contains(view, "subject  ") {
		t.Errorf("G should show the end:\n%s", view)
	}
	// A taller window leaves fewer lines to scroll: the position must follow.
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 60})
	if end := max(len(m.cert.lines)-m.certRows(), 0); m.cert.scroll > end {
		t.Errorf("scroll %d past the end %d after a resize", m.cert.scroll, end)
	}
}

// Long values wrap. A fingerprint or a URL cut at the box edge is useless.
func TestCertViewWrapsAndFits(t *testing.T) {
	long := strings.Repeat("very-long-label-", 3) + "x.example.com"
	der := makeDER(t, long, "a.example.com")
	for _, size := range [][2]int{{140, 40}, {80, 24}, {50, 12}} {
		m, _ := certModel(t, der, nil)
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		loadHistory(m, cert("42", "CN=Test CA", now, "a.example.com"))
		_, cmd := m.Update(key("c"))
		deliver(t, m, cmd)

		lines := strings.Split(m.render(), "\n")
		if len(lines) != size[1] {
			t.Errorf("%dx%d: %d lines, want %d", size[0], size[1], len(lines), size[1])
		}
		for i, l := range lines {
			if w := ansi.StringWidth(l); w > size[0] {
				t.Errorf("%dx%d: line %d is %d wide", size[0], size[1], i, w)
			}
		}
		// Every character of the fingerprint is on screen somewhere, whatever the width.
		sha := m.cert.details.SHA256
		var all strings.Builder
		for _, l := range m.cert.lines {
			all.WriteString(strings.TrimSpace(strings.TrimPrefix(ansi.Strip(l), "sha256")))
		}
		if !strings.Contains(all.String(), sha) {
			t.Errorf("%dx%d: the fingerprint %s was cut:\n%s", size[0], size[1], sha, ansi.Strip(strings.Join(m.cert.lines, "\n")))
		}
		for _, l := range m.cert.lines {
			if w := ansi.StringWidth(l); w > m.innerWidth() && m.innerWidth() >= certLabelWidth+20 {
				t.Errorf("%dx%d: content line is %d wide, the box holds %d: %q", size[0], size[1], w, m.innerWidth(), ansi.Strip(l))
			}
		}
	}
}

func TestCertViewKeysAndTabs(t *testing.T) {
	m, calls := certModel(t, makeDER(t, "api.example.com"), nil)
	loadHistory(m, cert("42", "CN=Test CA", now, "api.example.com"))

	// Names, Logs and Sources rows aren't certificates.
	for _, tab := range []string{"3", "4", "5"} {
		m.Update(key(tab))
		if _, cmd := m.Update(key("c")); cmd != nil || m.cert.open {
			t.Errorf("tab %s: c opened a certificate", tab)
		}
	}
	m.Update(key("1"))
	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)

	// The table's keys are off while the view is open: no domain prompt, no tab switch, no filter.
	for _, k := range []string{"d", "2", "/", "s", "r", "w", "enter"} {
		m.Update(key(k))
	}
	if !m.cert.open || m.editingDomain || m.filtering || m.tab != tabHistory || m.source != "auto" || len(*calls) != 1 {
		t.Errorf("open=%v prompt=%v filter=%v tab=%v source=%s", m.cert.open, m.editingDomain, m.filtering, m.tab, m.source)
	}
	if cmd := m.handlePaste(tea.PasteMsg{Content: "other.org"}); cmd != nil || m.editingDomain {
		t.Error("a paste opened the domain prompt over the certificate")
	}

	// No backend (an embedder that doesn't wire one) is an error message, not a panic.
	m.Update(key("esc"))
	m.opts.Backend.Inspect = nil
	clear(m.certCache)
	if _, cmd := m.Update(key("c")); cmd != nil || !strings.Contains(plainView(m), "no certificate to load") {
		t.Errorf("without a backend:\n%s", plainView(m))
	}

	// q still quits from inside the view.
	if _, cmd := m.Update(key("q")); cmd == nil {
		t.Error("q should quit")
	}
}

func TestCertCacheIsBounded(t *testing.T) {
	m := newTestModel(t)
	for i := range maxCertCache * 3 {
		m.certDone(certDoneMsg{key: fmt.Sprint(i), details: ct.Details{Serial: fmt.Sprint(i)}})
	}
	if n := len(m.certCache); n == 0 || n > maxCertCache {
		t.Errorf("cache holds %d certificates, want 1 to %d", n, maxCertCache)
	}
}

// The expiry text follows the model's clock, not the wall clock.
func TestCertViewUsesModelClock(t *testing.T) {
	m, _ := certModel(t, makeDER(t, "api.example.com"), nil)
	loadHistory(m, cert("42", "CN=Test CA", now, "api.example.com"))
	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)
	want := fmt.Sprintf("(%d days left)", int(now.AddDate(0, 2, 0).Sub(now)/(24*time.Hour)))
	if !strings.Contains(plainView(m), want) {
		t.Errorf("want %q in:\n%s", want, plainView(m))
	}
}

// A History row that came with its certificate (the crt.sh database and Cert
// Spotter send it) opens from that copy: crt.sh's download takes tens of seconds.
func TestCertViewHistoryRowWithItsOwnDER(t *testing.T) {
	der := makeDER(t, "api.example.com")
	m, calls := certModel(t, nil, nil)
	row := cert("42", "CN=Test CA", now.AddDate(0, 2, 0), "api.example.com")
	row.DER = der
	loadHistory(m, row)

	_, cmd := m.Update(key("c"))
	deliver(t, m, cmd)
	if len(*calls) != 1 || string((*calls)[0].der) != string(der) {
		t.Fatalf("backend calls = %+v, want the row's own DER and no download", *calls)
	}
	if view := plainView(m); !strings.Contains(view, "dns names      api.example.com") || !strings.Contains(view, "https://crt.sh/?id=42") {
		t.Errorf("view:\n%s", view)
	}
}
