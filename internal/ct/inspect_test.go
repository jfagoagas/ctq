package ct

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// crt.sh id 987119772: an OV certificate for example.org with 8 SANs and 3 SCTs.
// The expected values were read with openssl.
func TestInspectRealCertificate(t *testing.T) {
	der := readPEM(t, "crtsh-987119772.pem")
	d, err := Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, got, want string }{
		{"subject", d.Subject, "CN=www.example.org,OU=Technology,O=Internet Corporation for Assigned Names and Numbers,L=Los Angeles,ST=California,C=US"},
		{"issuer", d.Issuer, "CN=DigiCert SHA2 Secure Server CA,O=DigiCert Inc,C=US"},
		{"serial", d.Serial, "fd078dd48f1a2bd4d0f2ba96b6038fe"},
		{"sha256", d.SHA256, "9250711c54de546f4370e0c3d3a3ec45bc96092a25a4a71a1afa396af7047eb8"},
		{"public key", d.PublicKey, "RSA 2048"},
		{"signature", d.SignatureAlgorithm, "SHA256-RSA"},
		{"validation", d.Validation, "OV"},
		{"not before", d.NotBefore.Format(time.RFC3339), "2018-11-28T00:00:00Z"},
		{"not after", d.NotAfter.Format(time.RFC3339), "2020-12-02T12:00:00Z"},
		{"key usage", strings.Join(d.KeyUsage, "|"), "digital signature|key encipherment"},
		{"ext key usage", strings.Join(d.ExtKeyUsage, "|"), "server auth|client auth"},
		{"policies", strings.Join(d.Policies, "|"), "2.16.840.1.114412.1.1|2.23.140.1.2.2 (OV)"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.what, c.got, c.want)
		}
	}
	if d.Precertificate || d.CA || d.MustStaple {
		t.Errorf("precert=%v ca=%v must-staple=%v, want a plain leaf", d.Precertificate, d.CA, d.MustStaple)
	}
	if len(d.SPKISHA256) != 64 || len(d.SubjectKeyID) == 0 || len(d.AuthorityKeyID) == 0 {
		t.Errorf("spki %q, ski %q, aki %q", d.SPKISHA256, d.SubjectKeyID, d.AuthorityKeyID)
	}
	// Every SAN, in the certificate's order: nothing here is scoped to a domain.
	want := []string{"www.example.org", "example.com", "example.edu", "example.net", "example.org", "www.example.com", "www.example.edu", "www.example.net"}
	if !slices.Equal(d.DNSNames, want) {
		t.Errorf("DNSNames = %v, want %v", d.DNSNames, want)
	}
	if len(d.OCSP) == 0 || len(d.CRL) == 0 || len(d.CAIssuers) == 0 {
		t.Errorf("ocsp %v, crl %v, ca issuers %v", d.OCSP, d.CRL, d.CAIssuers)
	}

	if len(d.SCTs) != 3 {
		t.Fatalf("got %d SCTs, want 3: %+v", len(d.SCTs), d.SCTs)
	}
	for i, s := range []struct{ idPrefix, at string }{
		{"a4b90990b418581487bb13a2cc67700a", "2018-11-28T21:20:12.614Z"},
		{"8775bfe7597cf88c43995fbdf36eff56", "2018-11-28T21:20:12.821Z"},
		{"6f5376ac31f03119d89900a45115ff77", "2018-11-28T21:20:12.956Z"},
	} {
		id, err := base64.StdEncoding.DecodeString(d.SCTs[i].LogID)
		if err != nil || len(id) != 32 || !strings.HasPrefix(hex.EncodeToString(id), s.idPrefix) {
			t.Errorf("SCT %d: log id %q, want 32 bytes starting %s", i, d.SCTs[i].LogID, s.idPrefix)
		}
		if got := d.SCTs[i].Timestamp.Format("2006-01-02T15:04:05.000Z"); got != s.at {
			t.Errorf("SCT %d: timestamp %s, want %s", i, got, s.at)
		}
	}

	back, err := DecodeCertificate([]byte(d.PEM))
	if err != nil || !bytes.Equal(back, der) {
		t.Errorf("the PEM doesn't decode back to the same DER: %v", err)
	}
}

// crt.sh id 2854374664 is the same certificate with its outer signature algorithm
// replaced. Go refuses it, and Inspect must say so instead of showing half of it.
func TestInspectRejectsWhatGoRejects(t *testing.T) {
	if _, err := Inspect(readPEM(t, "crtsh-2854374664.pem")); err == nil {
		t.Error("expected an error for a certificate Go can't parse")
	}
	if _, err := Inspect([]byte("not a certificate")); err == nil {
		t.Error("expected an error for garbage")
	}
}

func sctBytes(logID byte, ms int) []byte {
	sct := cat(u(1, 0), bytes.Repeat([]byte{logID}, 32), u(8, ms), vec(2, nil), []byte{4, 3}, vec(2, []byte("sig")))
	return vec(2, sct)
}

func sctListExt(t *testing.T, scts ...[]byte) []byte {
	t.Helper()
	ext, err := asn1.Marshal(vec(2, cat(scts...)))
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

// makeRichCert issues a certificate with the extensions the real fixture lacks:
// the precertificate poison, must-staple, non-DNS SANs and hostile strings.
func makeRichCert(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://example.com/svc")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0xbeef),
		Subject:               pkix.Name{CommonName: "evil" + osc, Organization: []string{csi + "Org"}},
		DNSNames:              []string{"a.example.com", "cdn.other.net"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.7")},
		EmailAddresses:        []string{"ops@example.com"},
		URIs:                  []*url.URL{uri},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{
			{Id: oidPoison, Critical: true, Value: []byte{5, 0}},
			{Id: oidTLSFeature, Value: []byte{0x30, 3, 2, 1, 5}},
			{Id: oidSCTList, Value: sctListExt(t, sctBytes(1, 1_700_000_000_000), sctBytes(2, 1_700_000_001_000))},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestInspectExtensionsAndSanitizing(t *testing.T) {
	d, err := Inspect(makeRichCert(t))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Precertificate || !d.MustStaple || d.CA {
		t.Errorf("precert=%v must-staple=%v ca=%v, want true, true, false", d.Precertificate, d.MustStaple, d.CA)
	}
	if d.PublicKey != "ECDSA P-256" || d.Serial != "beef" {
		t.Errorf("public key %q, serial %q", d.PublicKey, d.Serial)
	}
	if !slices.Equal(d.IPAddresses, []string{"192.0.2.7"}) || !slices.Equal(d.EmailAddresses, []string{"ops@example.com"}) ||
		!slices.Equal(d.URIs, []string{"spiffe://example.com/svc"}) {
		t.Errorf("ips %v, emails %v, uris %v", d.IPAddresses, d.EmailAddresses, d.URIs)
	}
	if len(d.SCTs) != 2 || d.SCTs[1].Timestamp.UnixMilli() != 1_700_000_001_000 {
		t.Fatalf("SCTs = %+v", d.SCTs)
	}

	d.NameLogs(map[string]string{d.SCTs[0].LogID: "Test Log 2026"})
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	var text strings.Builder
	labels := map[string][]string{}
	for _, f := range d.Fields(now) {
		labels[f.Label] = f.Values
		fmt.Fprintln(&text, f.Label, strings.Join(f.Values, "\n"))
	}
	// The subject carries an OSC and a CSI. Neither may reach a terminal as-is.
	if strings.ContainsAny(text.String(), "\x1b\x07") {
		t.Errorf("control characters in the text form:\n%q", text.String())
	}
	if !strings.Contains(d.Subject, `\x1b`) {
		t.Errorf("subject = %q, want the escape sequences shown escaped", d.Subject)
	}
	for label, want := range map[string]string{
		"type":      "precertificate, must-staple",
		"not after": "2026-04-01 00:00:00 UTC  (expired 61 days ago)",
		"lifetime":  "90 days",
	} {
		if got := strings.Join(labels[label], "|"); got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
	}
	scts := labels["scts"]
	if len(scts) != 2 || !strings.HasSuffix(scts[0], "  Test Log 2026") || !strings.Contains(scts[1], "  log "+d.SCTs[1].LogID) {
		t.Errorf("scts = %q, want the first by name and the second by ID", scts)
	}
	if !slices.Equal(labels[FieldDNSNames], []string{"a.example.com", "cdn.other.net"}) {
		t.Errorf("dns names = %v", labels[FieldDNSNames])
	}
	if _, ok := labels["crl"]; ok {
		t.Error("empty fields must be left out")
	}

	if got := d.Fields(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)); !strings.Contains(fmt.Sprint(got), "(31 days left)") {
		t.Errorf("a valid certificate should say how long it has left: %v", got)
	}
	if got := d.Fields(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)); !strings.Contains(fmt.Sprint(got), "(not valid yet)") {
		t.Errorf("a future certificate should say so: %v", got)
	}
}

// A damaged SCT list must cost only the SCTs, never a panic or the whole certificate.
func TestParseSCTListTruncated(t *testing.T) {
	full := vec(2, cat(sctBytes(1, 1000), sctBytes(2, 2000)))
	for n := 0; n <= len(full); n++ {
		ext, err := asn1.Marshal(full[:n])
		if err != nil {
			t.Fatal(err)
		}
		got := parseSCTList(ext)
		if n == len(full) && len(got) != 2 {
			t.Errorf("full list: %d SCTs, want 2", len(got))
		}
		if n < len(full) && len(got) != 0 {
			t.Errorf("list cut at %d of %d bytes: got %d SCTs, want none", n, len(full), len(got))
		}
	}
	if got := parseSCTList([]byte("garbage")); got != nil {
		t.Errorf("garbage: %v", got)
	}
	// A version this code doesn't know is skipped, and the ones after it still read.
	v2 := vec(2, cat(u(1, 1), []byte("another layout")))
	got := parseSCTList(sctListExt(t, v2, sctBytes(9, 3000)))
	if len(got) != 1 || got[0].Timestamp.UnixMilli() != 3000 {
		t.Errorf("unknown version: %+v", got)
	}
}

func TestDecodeCertificate(t *testing.T) {
	der := makeCert(t, 1, "a.example.com")
	other := makeCert(t, 2, "b.example.com")
	block := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }

	for name, in := range map[string][]byte{
		"DER":               der,
		"PEM":               block("CERTIFICATE", der),
		"PEM with spaces":   append([]byte("\n\n  "), block("CERTIFICATE", der)...),
		"chain, leaf first": append(block("CERTIFICATE", der), block("CERTIFICATE", other)...),
		"key before cert":   append(block("PRIVATE KEY", []byte("k")), block("CERTIFICATE", der)...),
	} {
		got, err := DecodeCertificate(in)
		if err != nil || !bytes.Equal(got, der) {
			t.Errorf("%s: err %v, same DER %v", name, err, bytes.Equal(got, der))
		}
	}
	for name, in := range map[string][]byte{
		"empty":      nil,
		"whitespace": []byte(" \n"),
		"no cert":    block("PRIVATE KEY", []byte("k")),
		"broken PEM": []byte("-----BEGIN CERTIFICATE-----\nnot base64"),
	} {
		if _, err := DecodeCertificate(in); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestFetchCertificate(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "crtsh-987119772.pem"))
	if err != nil {
		t.Fatal(err)
	}
	const sha = "9250711c54de546f4370e0c3d3a3ec45bc96092a25a4a71a1afa396af7047eb8"
	var hits, lagging atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Query().Get("d") {
		case "987119772", sha:
			w.Header().Set("Content-Type", "application/pkix-cert")
			w.Write(fixture)
		case "500":
			fmt.Fprint(w, "<html>crt.sh is overloaded</html>") // crt.sh reports failures as 200 HTML
		case "7":
			// A server that is behind: the certificate shows up on the third request.
			if lagging.Add(1) < 3 {
				http.NotFound(w, r)
				return
			}
			w.Write(fixture)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := CrtSh{Client: testClient(0), BaseURL: srv.URL + "/"}

	for _, ref := range []string{"987119772", sha} {
		der, err := s.FetchCertificate(context.Background(), ref)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if d, err := Inspect(der); err != nil || d.SHA256 != sha {
			t.Errorf("%s: got certificate %s (err %v)", ref, d.SHA256, err)
		}
	}
	before := hits.Load()
	if _, err := s.FetchCertificate(context.Background(), "42"); err == nil || !strings.Contains(err.Error(), "crt.sh has no certificate 42") {
		t.Errorf("unknown id: %v", err)
	}
	if n := hits.Load() - before; n != notFoundTries {
		t.Errorf("a 404 was asked %d times, want %d: one crt.sh server saying no isn't final", n, notFoundTries)
	}
	if der, err := s.FetchCertificate(context.Background(), "7"); err != nil || len(der) == 0 {
		t.Errorf("a certificate that one server lacks should load from the next: %v", err)
	}
	if _, err := s.FetchCertificate(context.Background(), "500"); err == nil || !strings.Contains(err.Error(), "expected a certificate") {
		t.Errorf("HTML answer: %v", err)
	}

	// Only ids and fingerprints may be put in the URL.
	before = hits.Load()
	for _, ref := range []string{"", "1&q=%25", "example.com", "../etc", strings.Repeat("a", 63), strings.Repeat("g", 64)} {
		if _, err := s.FetchCertificate(context.Background(), ref); err == nil {
			t.Errorf("%q: expected an error", ref)
		}
	}
	if hits.Load() != before {
		t.Error("an invalid reference reached the server")
	}
}

func TestParseLogNames(t *testing.T) {
	names, err := parseLogNames([]byte(`{"operators":[
		{"name":"Google","logs":[{"description":"Argon2026","log_id":"QQ=="},{"description":"retired, still named","log_id":"Qg==","state":{"retired":{}}}]},
		{"name":"Sectigo","tiled_logs":[{"description":"Elephant\u001b[2J","log_id":"Qw=="},{"description":"no id"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"QQ==": "Argon2026", "Qg==": "retired, still named", "Qw==": `Elephant\x1b[2J`}
	if len(names) != len(want) {
		t.Fatalf("names = %v", names)
	}
	for id, name := range want {
		if names[id] != name {
			t.Errorf("names[%s] = %q, want %q", id, names[id], name)
		}
	}
	if _, err := parseLogNames([]byte("<html>")); err == nil {
		t.Error("expected an error for a body that isn't JSON")
	}
}

func TestCrtShRef(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for _, c := range []struct {
		cert Certificate
		want string
	}{
		{Certificate{ID: "42", Source: "crtsh"}, "42"},
		{Certificate{ID: "42", Source: "crtsh-db"}, "42"},
		{Certificate{ID: "7", Source: "certspotter", SHA256: sha}, sha},
		{Certificate{ID: "7", Source: "certspotter"}, ""}, // a Cert Spotter id means nothing to crt.sh
		{Certificate{ID: "ab12", Source: "Argon2026"}, ""},
	} {
		if got := c.cert.CrtShRef(); got != c.want {
			t.Errorf("%+v: ref %q, want %q", c.cert, got, c.want)
		}
	}
}

// Cert Spotter rows have no crt.sh id. The fingerprint is what lets ctq load them.
func TestCertSpotterKeepsFingerprint(t *testing.T) {
	sha := strings.Repeat("AB", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		row := `{"id":"%d","cert_sha256":"%s","dns_names":["a.example.com"],"not_before":"2026-09-01T00:00:00Z","not_after":"2026-12-01T00:00:00Z"}`
		fmt.Fprintf(w, "["+row+","+row+","+row+"]", 1, sha, 2, "", 3, "1&q=x")
	}))
	defer srv.Close()
	certs, err := CertSpotter{Client: testClient(0), BaseURL: srv.URL}.Search(context.Background(), "example.com", true, false)
	if err != nil || len(certs) != 3 {
		t.Fatalf("certs %+v, err %v", certs, err)
	}
	if certs[0].SHA256 != strings.ToLower(sha) || certs[1].SHA256 != "" || certs[2].SHA256 != "" {
		t.Errorf("fingerprints = %q, %q, %q", certs[0].SHA256, certs[1].SHA256, certs[2].SHA256)
	}
}

// Cert Spotter sends the certificate when asked. A row keeps it only if it
// matches the row's own fingerprint, and only within the memory budget.
func TestCertSpotterKeepsTheCertificate(t *testing.T) {
	der := readPEM(t, "crtsh-987119772.pem")
	sum := sha256.Sum256(der)
	sha, b64 := hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(der)
	var expand []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expand = r.URL.Query()["expand"]
		row := `{"id":"%d","cert_sha256":"%s","cert_der":"%s","dns_names":["a.example.com"],"not_before":"2026-09-01T00:00:00Z","not_after":"2026-12-01T00:00:00Z"}`
		fmt.Fprintf(w, "["+row+","+row+","+row+"]", 1, sha, b64, 2, strings.Repeat("ab", 32), b64, 3, sha, "")
	}))
	defer srv.Close()
	search := func() []Certificate {
		t.Helper()
		certs, err := CertSpotter{Client: testClient(0), BaseURL: srv.URL}.Search(context.Background(), "example.com", true, false)
		if err != nil || len(certs) != 3 {
			t.Fatalf("certs %d, err %v", len(certs), err)
		}
		return certs
	}

	certs := search()
	if !slices.Contains(expand, "cert_der") {
		t.Errorf("expand = %q, want cert_der requested", expand)
	}
	if !bytes.Equal(certs[0].DER, der) {
		t.Error("row 1 should keep its certificate")
	}
	if certs[1].DER != nil || certs[2].DER != nil {
		t.Error("a certificate that doesn't match the fingerprint, or a missing one, must not be kept")
	}
	if d, err := Inspect(certs[0].DER); err != nil || d.SHA256 != sha {
		t.Errorf("the kept certificate should open: %v", err)
	}

	orig := certspotterKeepBytes
	defer func() { certspotterKeepBytes = orig }()
	certspotterKeepBytes = len(der) - 1
	if certs := search(); certs[0].DER != nil || certs[0].SHA256 != sha {
		t.Error("over the budget the row gives up its certificate and keeps the fingerprint")
	}
}
