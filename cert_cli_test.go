package main

// End-to-end tests for `ctq cert`, through run() like the other commands, with
// crt.sh and the log list replaced by local fakes.

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfagoagas/ctq/internal/ct"
)

const (
	fixturePath = "internal/ct/testdata/crtsh-987119772.pem"
	fixtureSHA  = "9250711c54de546f4370e0c3d3a3ec45bc96092a25a4a71a1afa396af7047eb8"
)

// fakeCertHost stands in for crt.sh's certificate download: it knows the fixture
// by id and by fingerprint, and answers 404 for the rest.
func fakeCertHost(t *testing.T) *[]string {
	t.Helper()
	fixture, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := r.URL.Query().Get("d")
		asked = append(asked, d)
		if d != "987119772" && d != fixtureSHA {
			http.NotFound(w, r)
			return
		}
		w.Write(fixture)
	}))
	t.Cleanup(srv.Close)
	orig := crtshBase
	t.Cleanup(func() { crtshBase = orig })
	crtshBase = srv.URL + "/"
	return &asked
}

// stubLogNames replaces the log list and counts how often it is fetched.
func stubLogNames(t *testing.T, names map[string]string, err error) *int {
	t.Helper()
	calls := new(int)
	orig := logNamesFor
	t.Cleanup(func() { logNamesFor = orig })
	logNamesFor = func(context.Context, *ct.Client) (map[string]string, error) {
		*calls++
		return names, err
	}
	return calls
}

// The first SCT of the fixture, from Google's Pilot log.
const pilotLogID = "pLkJkLQYWBSHuxOizGdwCjw1mAT5G9+443fNDsgN3BA="

func TestCertFromCrtSh(t *testing.T) {
	asked := fakeCertHost(t)
	stubLogNames(t, map[string]string{pilotLogID: "Google 'Pilot' log"}, nil)

	code, stdout, stderr := runCLI(t, "cert", "987119772")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{
		"subject        CN=www.example.org,OU=Technology,",
		"issuer         CN=DigiCert SHA2 Secure Server CA,O=DigiCert Inc,C=US",
		"type           certificate, OV",
		"serial         fd078dd48f1a2bd4d0f2ba96b6038fe",
		"not after      2020-12-02 12:00:00 UTC  (expired ",
		"sha256         " + fixtureSHA,
		"public key     RSA 2048",
		"dns names      www.example.org\n               example.com\n",
		"scts           2018-11-28 21:20:12 UTC  Google 'Pilot' log\n               2018-11-28 21:20:12 UTC  log ",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}

	// The same certificate by fingerprint, as openssl prints it.
	colons := strings.ToUpper(fixtureSHA[:2])
	for i := 2; i < len(fixtureSHA); i += 2 {
		colons += ":" + strings.ToUpper(fixtureSHA[i:i+2])
	}
	code, byHash, stderr := runCLI(t, "cert", colons)
	if code != 0 || byHash != stdout {
		t.Errorf("by fingerprint: exit %d, stderr %q, same output %v", code, stderr, byHash == stdout)
	}
	if want := []string{"987119772", fixtureSHA}; strings.Join(*asked, " ") != strings.Join(want, " ") {
		t.Errorf("crt.sh was asked for %q, want %q", *asked, want)
	}
}

func TestCertFromFileAndStdin(t *testing.T) {
	fakeCertHost(t)
	logCalls := stubLogNames(t, nil, errors.New("the log list must not be fetched"))
	pemBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	derPath := filepath.Join(t.TempDir(), "cert.der")
	if err := os.WriteFile(derPath, block.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// -o json holds the whole record.
	code, stdout, stderr := runCLI(t, "cert", "-no-logs", "-o", "json", fixturePath)
	if code != 0 || stderr != "" {
		t.Fatalf("json: exit %d, stderr %q", code, stderr)
	}
	var d ct.Details
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, stdout)
	}
	if d.SHA256 != fixtureSHA || len(d.DNSNames) != 8 || len(d.SCTs) != 3 || d.SCTs[0].LogID != pilotLogID || d.SCTs[0].Log != "" {
		t.Errorf("json record: %+v", d)
	}

	// DER in, PEM out, and that PEM back in through stdin gives the same certificate.
	code, pemOut, stderr := runCLI(t, "cert", "-o", "pem", derPath)
	// Compared as DER: a Windows checkout gives the fixture CRLF line endings.
	if out, _ := pem.Decode([]byte(pemOut)); code != 0 || stderr != "" || out == nil || !bytes.Equal(out.Bytes, block.Bytes) {
		t.Fatalf("pem: exit %d, stderr %q, output\n%s", code, stderr, pemOut)
	}
	orig := stdin
	t.Cleanup(func() { stdin = orig })
	stdin = strings.NewReader(pemOut)
	code, stdout, stderr = runCLI(t, "cert", "-no-logs", "-")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "sha256         "+fixtureSHA) {
		t.Errorf("stdin: exit %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}
	if *logCalls != 0 {
		t.Errorf("the log list was fetched %d times with -no-logs or -o pem", *logCalls)
	}
}

// Without the log list the certificate is still worth printing: the SCTs fall back to log IDs.
func TestCertLogListFailure(t *testing.T) {
	stubLogNames(t, nil, errors.New("log list: HTTP 503"))
	code, stdout, stderr := runCLI(t, "cert", fixturePath)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stderr, "SCT logs are shown by ID: log list: HTTP 503") {
		t.Errorf("stderr = %q, want the reason the names are missing", stderr)
	}
	if !strings.Contains(stdout, "  log "+pilotLogID) {
		t.Errorf("stdout should show the log ID:\n%s", stdout)
	}
}

func TestCertErrors(t *testing.T) {
	fakeCertHost(t)
	stubLogNames(t, nil, nil)
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := "internal/ct/testdata/crtsh-2854374664.pem" // Go's parser rejects it

	for _, tc := range []struct {
		name      string
		args      []string
		code      int
		wantInErr string
	}{
		{"no argument", []string{"cert"}, 2, "expected exactly one certificate"},
		{"two arguments", []string{"cert", "1", "2"}, 2, "expected exactly one certificate"},
		{"unknown output", []string{"cert", "-o", "xml", "1"}, 2, `unknown output "xml"`},
		{"unknown flag", []string{"cert", "-nope", "1"}, 2, "flag provided but not defined"},
		{"neither file nor reference", []string{"cert", "example.com"}, 2, "is not a file, a crt.sh id or a SHA-256 fingerprint"},
		{"unknown id", []string{"cert", "42"}, 1, "crt.sh has no certificate 42"},
		{"file that is not a certificate", []string{"cert", garbage}, 1, "it is neither PEM nor DER"},
		{"certificate Go rejects", []string{"cert", tampered}, 1, "can't parse the certificate"},
		{"a directory", []string{"cert", dir}, 1, "is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, tc.args...)
			if code != tc.code {
				t.Errorf("exit %d, want %d (stderr %q)", code, tc.code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on failure", stdout)
			}
			if !strings.Contains(stderr, tc.wantInErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.wantInErr)
			}
		})
	}
}

func TestCertHelp(t *testing.T) {
	code, stdout, stderr := runCLI(t, "cert", "-h")
	if code != 0 || stderr != "" {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "Usage: ctq cert [flags] <crt.sh id | sha256 | file | ->\n") || !strings.Contains(stdout, "-no-logs") {
		t.Errorf("stdout = %q", stdout)
	}
	if _, stdout, _ := runCLI(t, "help"); !strings.Contains(stdout, "ctq cert ") {
		t.Errorf("the top-level usage doesn't list cert:\n%s", stdout)
	}
}
