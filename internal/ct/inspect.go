package ct

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Details is one certificate in full. Certificate is the row a search returns;
// this is what parsing the DER adds: every SAN (not only those in the queried
// scope), the key, the fingerprints, the extensions and the embedded SCTs.
// Every string that comes from the certificate is sanitized.
type Details struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"` // hex
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SHA256             string    `json:"sha256"`      // of the DER
	SPKISHA256         string    `json:"spki_sha256"` // of the SubjectPublicKeyInfo
	PublicKey          string    `json:"public_key"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	Precertificate     bool      `json:"precertificate"`
	CA                 bool      `json:"ca"`
	Validation         string    `json:"validation,omitempty"` // DV, OV, IV or EV, from the CA/Browser Forum policy
	MustStaple         bool      `json:"must_staple"`
	DNSNames           []string  `json:"dns_names"`
	IPAddresses        []string  `json:"ip_addresses,omitempty"`
	EmailAddresses     []string  `json:"email_addresses,omitempty"`
	URIs               []string  `json:"uris,omitempty"`
	KeyUsage           []string  `json:"key_usage,omitempty"`
	ExtKeyUsage        []string  `json:"ext_key_usage,omitempty"`
	Policies           []string  `json:"policies,omitempty"`
	SubjectKeyID       string    `json:"subject_key_id,omitempty"`
	AuthorityKeyID     string    `json:"authority_key_id,omitempty"`
	OCSP               []string  `json:"ocsp,omitempty"`
	CRL                []string  `json:"crl,omitempty"`
	CAIssuers          []string  `json:"ca_issuers,omitempty"`
	SCTs               []SCT     `json:"scts,omitempty"`
	PEM                string    `json:"pem"`
}

// SCT is a signed certificate timestamp embedded in a certificate: one log's
// promise to include it. Log is empty until NameLogs finds the log.
type SCT struct {
	LogID     string    `json:"log_id"` // base64, as in the log list
	Log       string    `json:"log,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

var (
	oidSCTList    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidPoison     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	oidTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
)

// The CA/Browser Forum policy OIDs say how the subject was validated.
var policyNames = map[string]string{
	"2.23.140.1.1":   "EV",
	"2.23.140.1.2.1": "DV",
	"2.23.140.1.2.2": "OV",
	"2.23.140.1.2.3": "IV",
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digital signature"},
	{x509.KeyUsageContentCommitment, "content commitment"},
	{x509.KeyUsageKeyEncipherment, "key encipherment"},
	{x509.KeyUsageDataEncipherment, "data encipherment"},
	{x509.KeyUsageKeyAgreement, "key agreement"},
	{x509.KeyUsageCertSign, "certificate sign"},
	{x509.KeyUsageCRLSign, "CRL sign"},
	{x509.KeyUsageEncipherOnly, "encipher only"},
	{x509.KeyUsageDecipherOnly, "decipher only"},
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:             "any",
	x509.ExtKeyUsageServerAuth:      "server auth",
	x509.ExtKeyUsageClientAuth:      "client auth",
	x509.ExtKeyUsageCodeSigning:     "code signing",
	x509.ExtKeyUsageEmailProtection: "email protection",
	x509.ExtKeyUsageTimeStamping:    "time stamping",
	x509.ExtKeyUsageOCSPSigning:     "OCSP signing",
}

// DecodeCertificate returns the DER of a certificate given as PEM or as DER.
// PEM input may hold a chain: the first certificate is the one returned. Text
// around the PEM blocks is skipped, so the output of `openssl s_client` works.
func DecodeCertificate(data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("no certificate: the input is empty")
	}
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		// DER is an ASN.1 SEQUENCE. Anything else is text without a PEM block, and
		// the parser's "malformed certificate" would say nothing useful about it.
		if data[0] != 0x30 {
			return nil, errors.New("no certificate in the input: it is neither PEM nor DER")
		}
		return data, nil
	}
	// pem.Decode wants BEGIN at the start of a line; an indented block isn't.
	for rest := data[bytes.Index(data, []byte("-----BEGIN ")):]; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no CERTIFICATE block in the PEM input")
		}
		if b.Type == "CERTIFICATE" {
			return b.Bytes, nil
		}
	}
}

// Inspect parses a DER certificate or precertificate. Go's parser is stricter than
// CAs have been, so certificates that CT logs accepted can fail here.
func Inspect(der []byte) (Details, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Details{}, err
	}
	sum := sha256.Sum256(der)
	d := Details{
		Subject:            sanitize(c.Subject.String()),
		Issuer:             sanitize(c.Issuer.String()),
		Serial:             c.SerialNumber.Text(16),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		SHA256:             hex.EncodeToString(sum[:]),
		SPKISHA256:         spkiSHA256(c),
		PublicKey:          publicKeyName(c),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		CA:                 c.BasicConstraintsValid && c.IsCA,
		DNSNames:           sanitizeAll(c.DNSNames),
		EmailAddresses:     sanitizeAll(c.EmailAddresses),
		SubjectKeyID:       hex.EncodeToString(c.SubjectKeyId),
		AuthorityKeyID:     hex.EncodeToString(c.AuthorityKeyId),
		OCSP:               sanitizeAll(c.OCSPServer),
		CRL:                sanitizeAll(c.CRLDistributionPoints),
		CAIssuers:          sanitizeAll(c.IssuingCertificateURL),
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
	if d.DNSNames == nil {
		d.DNSNames = []string{} // "dns_names": [] in JSON, like search
	}
	for _, ip := range c.IPAddresses {
		d.IPAddresses = append(d.IPAddresses, ip.String())
	}
	for _, u := range c.URIs {
		d.URIs = append(d.URIs, sanitize(u.String()))
	}
	for _, k := range keyUsageNames {
		if c.KeyUsage&k.bit != 0 {
			d.KeyUsage = append(d.KeyUsage, k.name)
		}
	}
	for _, e := range c.ExtKeyUsage {
		name, ok := extKeyUsageNames[e]
		if !ok {
			name = fmt.Sprintf("usage %d", e)
		}
		d.ExtKeyUsage = append(d.ExtKeyUsage, name)
	}
	for _, oid := range c.UnknownExtKeyUsage {
		d.ExtKeyUsage = append(d.ExtKeyUsage, oid.String())
	}
	for _, oid := range c.Policies {
		s := oid.String()
		if name, ok := policyNames[s]; ok {
			d.Validation = name
			s += " (" + name + ")"
		}
		d.Policies = append(d.Policies, s)
	}
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(oidPoison):
			d.Precertificate = true
		case e.Id.Equal(oidTLSFeature):
			// status_request (5) is what makes a certificate "must-staple".
			var features []int
			if _, err := asn1.Unmarshal(e.Value, &features); err == nil {
				for _, f := range features {
					d.MustStaple = d.MustStaple || f == 5
				}
			}
		case e.Id.Equal(oidSCTList):
			d.SCTs = parseSCTList(e.Value)
		}
	}
	return d, nil
}

func sanitizeAll(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = sanitize(s)
	}
	return out
}

func publicKeyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

// parseSCTList decodes the SCT list extension (RFC 6962 section 3.3): an OCTET
// STRING holding a TLS vector of serialized SCTs. It returns what it could read,
// since a broken list shouldn't hide the rest of the certificate.
func parseSCTList(ext []byte) []SCT {
	var list []byte
	if rest, err := asn1.Unmarshal(ext, &list); err != nil || len(rest) != 0 {
		return nil
	}
	outer := &tlsReader{b: list}
	r := &tlsReader{b: outer.vec(2)}
	var out []SCT
	for outer.err == nil && len(r.b) > 0 {
		s := &tlsReader{b: r.vec(2)}
		if r.err != nil {
			break
		}
		version, logID, ms := s.uint(1), s.bytes(32), s.uint(8)
		if s.err != nil || version != 0 {
			continue // a later version has another layout
		}
		out = append(out, SCT{
			LogID:     base64.StdEncoding.EncodeToString(logID),
			Timestamp: time.UnixMilli(int64(ms)).UTC(), //nolint:gosec // G115: a timestamp past 2^63 ms only prints as a wrong date
		})
	}
	return out
}

// NameLogs fills in the name of each SCT's log. names maps a log ID to its name, see FetchLogNames.
func (d *Details) NameLogs(names map[string]string) {
	for i := range d.SCTs {
		d.SCTs[i].Log = names[d.SCTs[i].LogID]
	}
}

// Field is one labelled entry of the text form of Details. A list has one value per line.
type Field struct {
	Label  string
	Values []string
}

// Fields is the text form of Details, in display order. Empty entries are left out.
func (d Details) Fields(now time.Time) []Field {
	var out []Field
	add := func(label string, values ...string) {
		if len(values) > 0 && (len(values) > 1 || values[0] != "") {
			out = append(out, Field{label, values})
		}
	}
	kind := "certificate"
	switch {
	case d.Precertificate:
		kind = "precertificate"
	case d.CA:
		kind = "CA certificate"
	}
	if d.Validation != "" {
		kind += ", " + d.Validation
	}
	if d.MustStaple {
		kind += ", must-staple"
	}
	const stamp = "2006-01-02 15:04:05 MST"
	days := func(t time.Duration) int { return int(t.Hours() / 24) }
	state := fmt.Sprintf("%d days left", days(d.NotAfter.Sub(now)))
	switch {
	case d.NotAfter.Before(now):
		state = fmt.Sprintf("expired %d days ago", days(now.Sub(d.NotAfter)))
	case d.NotBefore.After(now):
		state = "not valid yet"
	}

	add("subject", d.Subject)
	add("issuer", d.Issuer)
	add("type", kind)
	add("serial", d.Serial)
	add("not before", d.NotBefore.Format(stamp))
	add("not after", d.NotAfter.Format(stamp)+"  ("+state+")")
	add("lifetime", fmt.Sprintf("%d days", days(d.NotAfter.Sub(d.NotBefore))))
	add("sha256", d.SHA256)
	add("spki sha256", d.SPKISHA256)
	add("public key", d.PublicKey)
	add("signature", d.SignatureAlgorithm)
	add(FieldDNSNames, d.DNSNames...)
	add("ip addresses", d.IPAddresses...)
	add("emails", d.EmailAddresses...)
	add("uris", d.URIs...)
	add("key usage", strings.Join(d.KeyUsage, ", "))
	add("ext key usage", strings.Join(d.ExtKeyUsage, ", "))
	add("policies", d.Policies...)
	add("subject key", d.SubjectKeyID)
	add("issuer key", d.AuthorityKeyID)
	add("ocsp", d.OCSP...)
	add("crl", d.CRL...)
	add("ca issuers", d.CAIssuers...)
	scts := make([]string, len(d.SCTs))
	for i, s := range d.SCTs {
		log := s.Log
		if log == "" {
			log = "log " + s.LogID
		}
		scts[i] = s.Timestamp.Format(stamp) + "  " + log
	}
	add("scts", scts...)
	return out
}

// FieldDNSNames is the label of the SAN list in Fields, for callers that mark the names in scope.
const FieldDNSNames = "dns names"

// CrtShRef is how to ask crt.sh for this certificate: by SHA-256 when the source
// gave one, by crt.sh id for crt.sh's own rows. It is empty when there is no way.
func (c Certificate) CrtShRef() string {
	switch {
	case c.SHA256 != "":
		return c.SHA256
	case c.Source == "crtsh" || c.Source == "crtsh-db":
		return c.ID
	}
	return ""
}

// How often and how far apart FetchCertificate asks before it believes a 404.
const (
	notFoundTries = 3
	notFoundPause = 300 * time.Millisecond
)

// A crt.sh id or a SHA-256 fingerprint. Anything else must not reach the URL.
var crtshRefRe = regexp.MustCompile(`^([0-9]{1,19}|[0-9a-fA-F]{64})$`)

// IsCrtShRef reports whether s is a crt.sh certificate id or a SHA-256 fingerprint.
func IsCrtShRef(s string) bool { return crtshRefRe.MatchString(s) }

// FetchCertificate downloads one certificate from crt.sh as DER. ref is a crt.sh
// id or the certificate's SHA-256. It goes through crt.sh's web server, not its
// database, so it doesn't wait in the queue a search does.
func (s CrtSh) FetchCertificate(ctx context.Context, ref string) ([]byte, error) {
	if !IsCrtShRef(ref) {
		return nil, fmt.Errorf("crt.sh: %q is not a certificate id or a SHA-256 fingerprint", ref)
	}
	ctx = withSource(ctx, s.Name())
	base := s.BaseURL
	if base == "" {
		base = "https://crt.sh/"
	}
	// A 404 here is not final. crt.sh answers from several servers and they lag each
	// other: one of them can 404 an id that its own search returned a minute ago.
	var resp *Response
	var err error
	for try := 1; ; try++ {
		resp, err = s.Client.Get(ctx, base+"?d="+ref, nil)
		if !IsNotFound(err) || try == notFoundTries {
			break
		}
		Trace(ctx, LevelWarn, "404 for %s, asking again: crt.sh's servers don't all hold the same certificates", ref)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(notFoundPause):
		}
	}
	if IsNotFound(err) {
		return nil, fmt.Errorf("crt.sh has no certificate %s (asked %d times; it doesn't hold every certificate, and recent ones reach its servers at different times)", ref, notFoundTries)
	}
	if err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	// crt.sh answers in PEM, and reports its own failures as HTML pages.
	if !bytes.Contains(resp.Body, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, fmt.Errorf("crt.sh: expected a certificate, got %s", snippet(resp.Body))
	}
	return DecodeCertificate(resp.Body)
}

// AllLogsURL is Chrome's list of every CT log it has known, retired ones included.
// SCTs in old certificates name logs that LogListURL no longer carries.
const AllLogsURL = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"

// FetchLogNames maps each log's ID to its name, for Details.NameLogs.
func FetchLogNames(ctx context.Context, c *Client) (map[string]string, error) {
	resp, err := c.Get(withSource(ctx, "loglist"), AllLogsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("log list: %w", err)
	}
	return parseLogNames(resp.Body)
}

func parseLogNames(body []byte) (map[string]string, error) {
	var ll logListJSON
	if err := json.Unmarshal(body, &ll); err != nil {
		return nil, fmt.Errorf("log list: %w", err)
	}
	names := map[string]string{}
	for _, op := range ll.Operators {
		for _, items := range [][]logListItem{op.Logs, op.TiledLogs} {
			for _, it := range items {
				if it.LogID != "" {
					names[it.LogID] = sanitize(it.Description)
				}
			}
		}
	}
	return names, nil
}
