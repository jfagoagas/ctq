package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/jfagoagas/ctq/internal/ct"
)

// certView is the full-screen view of one certificate, opened with c from History
// or Live. It replaces the main box until it's closed, and keeps its own copy of
// the certificate: the row it came from can move or go while it's open.
type certView struct {
	open    bool
	key     string // the row's key, which is also the cache key
	title   string
	link    string // the certificate's page on crt.sh, when there is one
	loading bool
	cancel  context.CancelFunc
	err     error
	loaded  bool
	details ct.Details
	lines   []string // rendered for the current width
	scroll  int
}

type certDoneMsg struct {
	gen     int
	key     string
	details ct.Details
	err     error
}

const (
	maxCertCache   = 64 // parsed certificates kept for the session
	certLabelWidth = 15
)

var styleCertLabel = lipgloss.NewStyle().Foreground(colorDim).Width(certLabelWidth)

// openCert shows the certificate of the selected History or Live row. Live rows
// carry their DER; History rows are downloaded from crt.sh, by id or fingerprint.
func (m *Model) openCert() tea.Cmd {
	cur := m.table.Cursor()
	if cur < 0 || cur >= len(m.visible) || cur >= len(m.rowKeys) {
		return nil
	}
	idx := m.visible[cur]
	var c ct.Certificate
	var der []byte
	switch m.tab {
	case tabHistory:
		c = m.history[idx]
		der = c.DER
	case tabLive:
		mt := m.liveAt(idx)
		c, der = mt.Certificate, mt.DER
	default:
		return nil
	}

	m.certGen++
	m.sel = selection{}
	m.cert = certView{open: true, key: m.rowKeys[cur], title: strings.Join(c.DNSNames, ", ")}
	ref := c.CrtShRef()
	switch {
	case len(ref) == 64:
		m.cert.link = "https://crt.sh/?q=" + ref
	case ref != "":
		m.cert.link = "https://crt.sh/?id=" + ref
	}
	if d, ok := m.certCache[m.cert.key]; ok {
		m.cert.details, m.cert.loaded = d, true
		m.buildCertLines()
		return nil
	}
	inspect := m.opts.Backend.Inspect
	if inspect == nil || (der == nil && ref == "") {
		m.cert.err = errors.New("this row has no certificate to load: its source gave neither the certificate nor a fingerprint")
		m.buildCertLines()
		return nil
	}

	ctx, cancel := context.WithCancel(ct.WithTracer(m.ctx, m.sink.trace))
	m.cert.cancel, m.cert.loading = cancel, true
	gen, key, trace, warn := m.certGen, m.cert.key, m.sink.trace, m.sink
	return func() tea.Msg {
		d, err := inspect(ctx, ref, der, warn)
		if err != nil && !errors.Is(err, context.Canceled) {
			trace("cert", ct.LevelError, err.Error())
		}
		return certDoneMsg{gen: gen, key: key, details: d, err: err}
	}
}

func (m *Model) closeCert() {
	if m.cert.cancel != nil {
		m.cert.cancel()
	}
	m.cert = certView{}
	m.sel = selection{}
}

func (m *Model) certDone(msg certDoneMsg) {
	if msg.err == nil {
		if len(m.certCache) >= maxCertCache {
			clear(m.certCache)
		}
		m.certCache[msg.key] = msg.details
	}
	if msg.gen != m.certGen || !m.cert.open {
		return // closed, or another certificate was opened meanwhile
	}
	m.cert.loading, m.cert.cancel = false, nil
	m.cert.err, m.cert.details, m.cert.loaded = msg.err, msg.details, msg.err == nil
	m.buildCertLines()
}

func (m *Model) handleCertKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	page := max(m.certRows()-1, 1)
	switch msg.String() {
	case "q", "ctrl+c":
		m.closeCert()
		return m.quit()
	case "esc", "c":
		m.closeCert()
	case "y":
		if m.cert.loaded {
			return m, m.copyText(m.cert.details.PEM)
		}
	case "up", "k":
		m.scrollCert(-1)
	case "down", "j":
		m.scrollCert(1)
	case "pgup", "b":
		m.scrollCert(-page)
	case "pgdown", "space", " ", "f":
		m.scrollCert(page)
	case "home", "g":
		m.scrollCert(-len(m.cert.lines))
	case "end", "G":
		m.scrollCert(len(m.cert.lines))
	}
	return m, nil
}

func (m *Model) scrollCert(by int) {
	m.cert.scroll = min(max(m.cert.scroll+by, 0), max(len(m.cert.lines)-m.certRows(), 0))
}

// certBoxHeight is the whole area between the header and the status line: the
// view takes the room of the main box and of the details box.
func (m *Model) certBoxHeight() int { return max(m.height-chromeRows, 7) }

// certRows is how many lines of the certificate fit.
func (m *Model) certRows() int { return m.certBoxHeight() - 2 }

// buildCertLines renders the view's content for the current width. Values wrap
// instead of being cut: a fingerprint or a URL missing its end is useless.
func (m *Model) buildCertLines() {
	width := max(m.innerWidth()-certLabelWidth, 20)
	var lines []string
	wrapped := func(label, value string, style func(string) string) {
		for i, l := range strings.Split(ansi.Wrap(value, width, " "), "\n") {
			if i > 0 {
				label = ""
			}
			lines = append(lines, styleCertLabel.Render(label)+style(l))
		}
	}
	plain := func(s string) string { return s }

	switch {
	case m.cert.err != nil:
		wrapped("error", m.cert.err.Error(), func(s string) string { return styleErr.Render(s) })
		if m.cert.link != "" {
			lines = append(lines, "")
			wrapped("crt.sh", m.cert.link, plain)
		}
	case m.cert.loaded:
		for _, f := range m.cert.details.Fields(m.now()) {
			labels := []string{f.Label}
			style := func(string) func(string) string { return plain }
			if f.Label == ct.FieldDNSNames && len(f.Values) > 1 {
				// Certificates shared by many sites (CDNs, SaaS) carry names of other
				// domains. They're the reason to look here, but shouldn't bury the ones searched for.
				inScope := 0
				for _, v := range f.Values {
					if ct.Matches(v, m.domain, m.opts.Subdomains) {
						inScope++
					}
				}
				labels = append(labels, fmt.Sprintf("%d total", len(f.Values)))
				if inScope != len(f.Values) {
					labels = append(labels, fmt.Sprintf("%d in scope", inScope))
					style = func(v string) func(string) string {
						if ct.Matches(v, m.domain, m.opts.Subdomains) {
							return plain
						}
						return func(s string) string { return styleDim.Render(s) }
					}
				}
			}
			start := len(lines)
			for _, v := range f.Values {
				wrapped("", v, style(v))
			}
			// The labels go down the left of the field's first lines.
			for i, l := range labels {
				if start+i < len(lines) {
					lines[start+i] = styleCertLabel.Render(l) + strings.TrimPrefix(lines[start+i], styleCertLabel.Render(""))
				}
			}
		}
		if m.cert.link != "" {
			wrapped("crt.sh", m.cert.link, plain)
		}
	}
	m.cert.lines = lines
	m.scrollCert(0) // a narrower or shorter window may have left the scroll past the end
}

func (m *Model) certBox() string {
	w, h, rows := m.boxWidth(), m.certBoxHeight(), m.certRows()
	title := boxTitle("Certificate", colorAccent)
	if m.cert.title != "" {
		title += styleDim.Render(truncate(m.cert.title, max(w/2, 10))) + " "
	}
	if m.cert.loading {
		return box(title, "", styleEmpty.Render(m.spinner.View()+" Loading the certificate…"), w, h, true)
	}
	n := len(m.cert.lines)
	from := min(m.cert.scroll, max(n-rows, 0))
	to := min(from+rows, n)
	right := ""
	if n > rows {
		right = styleDim.Render(fmt.Sprintf("%d-%d/%d", from+1, to, n))
	}
	return box(title, right, strings.Join(m.cert.lines[from:to], "\n"), w, h, true)
}
