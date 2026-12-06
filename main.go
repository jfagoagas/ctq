// Command ctq queries Certificate Transparency for a domain.
//
//	ctq search [flags] <domain>   certificates already logged (crt.sh, Cert Spotter)
//	ctq watch  [flags] <domain>   new certificates, tailed directly from all CT logs
//	ctq tui    [flags] [domain]   interactive: history, live feed and subdomain inventory
//	ctq cert   [flags] <cert>     one certificate in full: a crt.sh id, a SHA-256, a file or stdin
//	ctq version                   print the version
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/jfagoagas/ctq/internal/ct"
	"github.com/jfagoagas/ctq/internal/tui"
)

const usage = `ctq: query Certificate Transparency for a domain

Usage:
  ctq search [flags] <domain>   certificates already logged (crt.sh, Cert Spotter)
  ctq watch  [flags] <domain>   new certificates, tailed directly from all CT logs
  ctq tui    [flags] [domain]   interactive: history, live feed and subdomain inventory
  ctq cert   [flags] <cert>     one certificate in full: a crt.sh id, a SHA-256, a file or stdin
  ctq version                   print the version

Run "ctq <command> -h" for flags.
`

// Test seams: tests point these at local fakes instead of the real services.
var (
	searcherFor = newSearcher
	fetchLogs   = ct.FetchLogs
	logNamesFor = ct.FetchLogNames
	crtshBase   = ""                  // where certificates are downloaded from; empty means crt.sh
	stdin       = io.Reader(os.Stdin) // what `ctq cert -` reads
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ct.UserAgent = "ctq/" + buildVersion()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// Valid values for -source and -o, checked right after flag parsing so a typo
// fails before any network work.
var (
	sources = []string{"auto", "crtsh-db", "crtsh", "certspotter"}
	outputs = []string{"names", "table", "json"}

	certOutputs = []string{"text", "json", "pem"}
)

// usageError is a bad command line: a flag, flag value or domain argument. run exits 2 on it.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usageErrorf(format string, a ...any) error {
	return usageError{fmt.Errorf(format, a...)}
}

// run executes one ctq command and returns the process exit code: 0 on success
// (and for -h), 1 when the command fails, 2 for a bad command line, and 130 when
// Ctrl-C interrupts a search, so `ctq search x > f && next` stops there.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "search":
		err = runSearch(ctx, args[1:], stdout, stderr)
	case "watch":
		err = runWatch(ctx, args[1:], stdout, stderr)
	case "tui":
		err = runTUI(ctx, args[1:], stdout, stderr)
	case "cert":
		err = runCert(ctx, args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, versionString())
		return 0
	default:
		fmt.Fprintf(stderr, "ctq: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	var ue usageError
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "ctq: %v\n", err)
		return 2
	case args[0] == "search" && ctx.Err() != nil:
		// Interrupted: the output may be partial even when the search returned.
		return 130
	case err != nil && !errors.Is(err, context.Canceled):
		fmt.Fprintf(stderr, "ctq: %v\n", err)
		return 1
	}
	return 0
}

// newFlagSet returns a flag set whose usage shows "ctq <synopsis>" and the flags.
func newFlagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: ctq %s\n\nFlags:\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses args and leaves fs writing to stderr. The usage that -h asks
// for goes to stdout; a parse error and its usage go to stderr as a usageError.
func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) error {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	fs.SetOutput(stderr)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, buf.String())
		return err
	}
	fmt.Fprint(stderr, buf.String())
	if err != nil {
		return usageError{err}
	}
	return nil
}

// parseArgs parses flags and the one domain argument.
func parseArgs(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) (string, error) {
	if err := parseFlags(fs, args, stdout, stderr); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return "", usageErrorf("expected exactly one domain")
	}
	return normalizeDomain(fs.Arg(0))
}

func normalizeDomain(s string) (string, error) {
	d, err := ct.NormalizeDomain(s)
	if err != nil {
		return "", usageError{err}
	}
	return d, nil
}

// checkChoice rejects a flag value outside choices.
func checkChoice(what, value string, choices []string) error {
	if !slices.Contains(choices, value) {
		return usageErrorf("unknown %s %q (want %s)", what, value, strings.Join(choices, ", "))
	}
	return nil
}

// checkWatchFlags rejects values that would crash or stall the watcher.
func checkWatchFlags(interval time.Duration, workers int) error {
	if interval <= 0 {
		return usageErrorf("-interval must be positive, got %s", interval)
	}
	if workers <= 0 {
		return usageErrorf("-workers must be positive, got %d", workers)
	}
	return nil
}

func runSearch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("search", "search [flags] <domain>")
	source := fs.String("source", "auto", "auto | crtsh-db | crtsh | certspotter")
	output := fs.String("o", "names", "names | table | json")
	exact := fs.Bool("exact", false, "only the domain itself, no subdomains")
	expired := fs.Bool("expired", false, "include expired certificates (crt.sh sources only)")
	issuer := fs.String("issuer", "", "only certs whose issuer contains this (case-insensitive)")
	timeout := fs.Duration("timeout", 60*time.Second, "per-request timeout")
	verbose := fs.Bool("v", false, "print each source's connections, requests, retries and fallbacks to stderr")
	domain, err := parseArgs(fs, args, stdout, stderr)
	if err != nil {
		return err
	}
	if err := checkChoice("source", *source, sources); err != nil {
		return err
	}
	if err := checkChoice("output", *output, outputs); err != nil {
		return err
	}

	s, err := searcherFor(*source, *timeout, stderr)
	if err != nil {
		return err
	}
	if *verbose {
		ctx = ct.WithTracer(ctx, func(source string, level ct.Level, msg string) {
			fmt.Fprintf(stderr, "%s %-11s %s%s\n", time.Now().Format("15:04:05"), source, [...]string{"", "warning: ", "error: "}[level], msg)
		})
	}
	certs, err := s.Search(ctx, domain, !*exact, *expired)
	if err != nil {
		return err
	}
	if *issuer != "" {
		needle := strings.ToLower(*issuer)
		kept := certs[:0]
		for _, c := range certs {
			if strings.Contains(strings.ToLower(c.Issuer), needle) {
				kept = append(kept, c)
			}
		}
		certs = kept
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].NotBefore.After(certs[j].NotBefore) })
	return writeSearch(stdout, *output, certs, time.Now())
}

func newSearcher(source string, timeout time.Duration, warn io.Writer) (ct.Searcher, error) {
	spotter := ct.CertSpotter{Client: ct.NewClient(timeout, 2), APIKey: os.Getenv("CERTSPOTTER_API_KEY"), Warn: warn}
	if spotter.APIKey != "" {
		// A paid key is limited by its quota, not the page count: a 429 ends the search instead.
		spotter.MaxPages = ct.CertSpotterKeyedMaxPages
	}
	// The guest pool queues every statement for about a minute before running it, and
	// crt.sh often refuses connections for tens of seconds: 4 retries back off for 75s.
	db := ct.CrtShDB{Timeout: max(timeout, 3*time.Minute), Retries: 4, Backoff: 5 * time.Second, Warn: warn}
	switch source {
	case "crtsh-db":
		return db, nil
	case "crtsh":
		return ct.CrtSh{Client: ct.NewClient(timeout, 3)}, nil
	case "certspotter":
		return spotter, nil
	case "auto":
		// Short leash on the crt.sh API: when its DB is overloaded, minutes of retries only delay the fallback.
		// It stays in the chain for networks that block port 5432.
		web := ct.CrtSh{Client: ct.NewClient(min(timeout, 30*time.Second), 1)}
		return ct.Auto{Sources: []ct.Searcher{db, web, spotter}, Warn: warn}, nil
	}
	return nil, fmt.Errorf("unknown source %q", source)
}

func writeSearch(w io.Writer, format string, certs []ct.Certificate, now time.Time) error {
	switch format {
	case "names":
		seen := map[string]struct{}{}
		var names []string
		for _, c := range certs {
			for _, n := range c.DNSNames {
				if _, ok := seen[n]; !ok {
					seen[n] = struct{}{}
					names = append(names, n)
				}
			}
		}
		sort.Strings(names)
		bw := bufio.NewWriter(w)
		for _, n := range names {
			fmt.Fprintln(bw, n) // a write error sticks, and Flush returns it
		}
		return bw.Flush()
	case "table":
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NOT BEFORE\tNOT AFTER\tSTATUS\tISSUER\tNAMES")
		for _, c := range certs {
			status := "valid"
			if c.Expired(now) {
				status = "expired"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"),
				status, ct.IssuerCN(c.Issuer), strings.Join(c.DNSNames, ","))
		}
		return tw.Flush()
	case "json":
		type row struct {
			ct.Certificate
			Expired bool `json:"expired"`
		}
		rows := make([]row, len(certs))
		for i, c := range certs {
			rows[i] = row{c, c.Expired(now)}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	default:
		return fmt.Errorf("unknown output %q", format)
	}
}

func runWatch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch", "watch [flags] <domain>")
	exact := fs.Bool("exact", false, "only the domain itself, no subdomains")
	interval := fs.Duration("interval", 15*time.Second, "poll interval per log")
	workers := fs.Int("workers", 4, "concurrent fetches per log")
	statePath := fs.String("state", "", "file to persist log offsets; resumes from it on restart")
	logFilter := fs.String("log", "", "only logs whose name contains this (case-insensitive)")
	asJSON := fs.Bool("json", false, "emit JSON lines")
	verbose := fs.Bool("v", false, "log progress and lag per log to stderr")
	domain, err := parseArgs(fs, args, stdout, stderr)
	if err != nil {
		return err
	}
	if err := checkWatchFlags(*interval, *workers); err != nil {
		return err
	}

	// A failed write to stdout (a full disk or an I/O error on a redirected file)
	// stops the watch with that error as the cause, so ctq exits 1 instead of
	// tailing logs into the void. A closed pipe never gets here: a write to a broken
	// pipe on fd 1 or 2 makes the Go runtime exit with SIGPIPE (see os/signal).
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)

	w, err := newWatcher(ctx, watchConfig{
		domain: domain, subdomains: !*exact, interval: *interval, workers: *workers,
		statePath: *statePath, logFilter: *logFilter, warn: stderr,
	})
	if err != nil {
		return err
	}
	tiled := 0
	for _, l := range w.Logs {
		if l.Tiled {
			tiled++
		}
	}
	fmt.Fprintf(stderr, "ctq: watching %d logs (%d tiled) for %s, Ctrl-C to stop\n", len(w.Logs), tiled, domain)

	enc := json.NewEncoder(stdout)
	w.Verbose = *verbose
	w.Emit = func(m ct.Match) {
		if *asJSON {
			// Emit calls are serialized (Watcher.emitMu), and stop is idempotent.
			if err := enc.Encode(m); err != nil {
				stop(fmt.Errorf("writing JSON to stdout: %w", err))
			}
			return
		}
		kind := "cert   "
		if m.Precert {
			kind = "precert"
		}
		if _, err := fmt.Fprintf(stdout, "%s  %s  %-24s  %s  [%s]\n", time.Now().UTC().Format(time.RFC3339), kind,
			ct.IssuerCN(m.Issuer), strings.Join(m.DNSNames, ","), m.Log); err != nil {
			stop(fmt.Errorf("writing to stdout: %w", err))
		}
	}
	err = w.Run(ctx)
	// Ctrl-C cancels the parent context, whose cause is context.Canceled: exit 0.
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	return err
}

type watchConfig struct {
	domain     string
	subdomains bool
	interval   time.Duration
	workers    int
	statePath  string
	logFilter  string
	warn       io.Writer
}

// newWatcher fetches the log list and loads saved offsets. The caller sets Emit.
func newWatcher(ctx context.Context, c watchConfig) (*ct.Watcher, error) {
	client := ct.NewClient(30*time.Second, 3)
	logs, err := fetchLogs(ctx, client, time.Now())
	if err != nil {
		return nil, err
	}
	if c.logFilter != "" {
		needle := strings.ToLower(c.logFilter)
		kept := logs[:0]
		for _, l := range logs {
			if strings.Contains(strings.ToLower(l.Name), needle) {
				kept = append(kept, l)
			}
		}
		logs = kept
	}
	if len(logs) == 0 {
		return nil, errors.New("no logs to watch")
	}
	state, err := ct.LoadState(c.statePath)
	if err != nil {
		return nil, err
	}
	return &ct.Watcher{
		Logs:       logs,
		NewReader:  func(l ct.Log) ct.LogReader { return ct.NewReader(client, l) },
		Domain:     c.domain,
		Subdomains: c.subdomains,
		Interval:   c.interval,
		Workers:    c.workers,
		State:      state,
		Warn:       c.warn,
	}, nil
}

func runTUI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("tui", "tui [flags] [domain]")
	source := fs.String("source", "auto", "auto | crtsh-db | crtsh | certspotter (press s to cycle)")
	exact := fs.Bool("exact", false, "only the domain itself, no subdomains")
	expired := fs.Bool("expired", false, "include expired certificates in history (crt.sh sources only)")
	noLive := fs.Bool("no-live", false, "don't tail CT logs on start (press w to toggle)")
	noMouse := fs.Bool("no-mouse", false, "leave the mouse to the terminal: no drag-to-copy, no wheel scrolling")
	timeout := fs.Duration("timeout", 60*time.Second, "per-request timeout for search")
	interval := fs.Duration("interval", 15*time.Second, "poll interval per log")
	workers := fs.Int("workers", 4, "concurrent fetches per log")
	statePath := fs.String("state", "", "file to persist log offsets; resumes from it on restart")
	cacheTTL := fs.Duration("cache-ttl", 15*time.Minute, "reuse a search result this long when switching sources or domains (r always searches again); 0 disables")
	if err := parseFlags(fs, args, stdout, stderr); err != nil {
		return err
	}
	// The domain is optional here: without one the TUI opens on the domain prompt.
	var domain string
	switch fs.NArg() {
	case 0:
	case 1:
		d, err := normalizeDomain(fs.Arg(0))
		if err != nil {
			return err
		}
		domain = d
	default:
		fs.Usage()
		return usageErrorf("expected at most one domain")
	}
	// Reject bad flag values before taking over the terminal.
	if err := checkChoice("source", *source, sources); err != nil {
		return err
	}
	if err := checkWatchFlags(*interval, *workers); err != nil {
		return err
	}

	ins := &inspector{client: ct.NewClient(min(*timeout, 30*time.Second), 2)}
	model := tui.New(ctx, tui.Options{
		Domain:     domain,
		Subdomains: !*exact,
		Expired:    *expired,
		Source:     *source,
		Watch:      !*noLive,
		CacheTTL:   *cacheTTL,
		NoMouse:    *noMouse,
		Backend: tui.Backend{
			Search: func(ctx context.Context, domain, source string, warn io.Writer) ([]ct.Certificate, error) {
				s, err := newSearcher(source, *timeout, warn)
				if err != nil {
					return nil, err
				}
				return s.Search(ctx, domain, !*exact, *expired)
			},
			Watch: func(ctx context.Context, domain string, h tui.WatchHooks) error {
				w, err := newWatcher(ctx, watchConfig{
					domain: domain, subdomains: !*exact, interval: *interval, workers: *workers,
					statePath: *statePath, warn: h.Warn,
				})
				if err != nil {
					return err
				}
				w.Emit, w.Progress, w.Error = h.Emit, h.Progress, h.Error
				return w.Run(ctx)
			},
			Inspect: func(ctx context.Context, ref string, der []byte, warn io.Writer) (ct.Details, error) {
				if der == nil {
					var err error
					if der, err = ins.fetch(ctx, ref); err != nil {
						return ct.Details{}, err
					}
				}
				d, err := ct.Inspect(der)
				if err != nil {
					return ct.Details{}, fmt.Errorf("can't parse the certificate: %w", err)
				}
				ins.nameLogs(ctx, &d, warn)
				return d, nil
			},
		},
	})
	_, err := tea.NewProgram(model, tea.WithContext(ctx)).Run()
	model.Shutdown(3 * time.Second) // let the watcher save -state before the process exits
	// SIGTERM cancels ctx and Bubble Tea reports that as "killed". It wraps panics in
	// ErrProgramKilled too, so only a cancelled context counts as a clean exit.
	if errors.Is(err, tea.ErrProgramKilled) && !errors.Is(err, tea.ErrProgramPanic) && ctx.Err() != nil {
		return nil //nolint:nilerr // a SIGTERM-cancelled TUI is a clean exit, see above
	}
	return err
}

// inspector loads and parses single certificates, for `ctq cert` and the TUI.
type inspector struct {
	client *ct.Client

	mu    sync.Mutex
	names map[string]string // log ID to log name, fetched on first use
}

// load reads a certificate from a file, from stdin ("-") or from crt.sh, by id or
// SHA-256. A file wins over a reference with the same spelling.
func (i *inspector) load(ctx context.Context, arg string) ([]byte, error) {
	if arg == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxCertInput))
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		return ct.DecodeCertificate(data)
	}
	f, err := os.Open(arg) //nolint:gosec // G304: the path is the user's own argument, and reading it is the command
	if err == nil {
		defer f.Close()
		// Said here because reading a directory fails with a different message on each OS.
		if st, err := f.Stat(); err == nil && st.IsDir() {
			return nil, fmt.Errorf("%s is a directory", arg)
		}
		data, err := io.ReadAll(io.LimitReader(f, maxCertInput))
		if err != nil {
			return nil, err
		}
		return ct.DecodeCertificate(data)
	}
	// openssl prints fingerprints as AA:BB:…
	ref := strings.ToLower(strings.ReplaceAll(arg, ":", ""))
	switch {
	case ct.IsCrtShRef(ref):
		// Whatever the open error was: Windows rejects a name with colons instead of not finding it.
		return i.fetch(ctx, ref)
	case errors.Is(err, os.ErrNotExist):
		return nil, usageErrorf("%q is not a file, a crt.sh id or a SHA-256 fingerprint", arg)
	}
	return nil, err
}

// maxCertInput caps a certificate read from a file or stdin. Real ones are a few KiB.
const maxCertInput = 1 << 20

func (i *inspector) fetch(ctx context.Context, ref string) ([]byte, error) {
	return ct.CrtSh{Client: i.client, BaseURL: crtshBase}.FetchCertificate(ctx, ref)
}

// nameLogs names the logs behind d's SCTs. The log list is fetched once and kept;
// a failed fetch only costs the names, and the next call tries again.
func (i *inspector) nameLogs(ctx context.Context, d *ct.Details, warn io.Writer) {
	if len(d.SCTs) == 0 {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.names == nil {
		names, err := logNamesFor(ctx, i.client)
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(warn, "ctq: SCT logs are shown by ID: %v\n", err)
			}
			return
		}
		i.names = names
	}
	d.NameLogs(i.names)
}

func runCert(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("cert", "cert [flags] <crt.sh id | sha256 | file | ->")
	output := fs.String("o", "text", "text | json | pem")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout")
	noLogs := fs.Bool("no-logs", false, "show SCT logs by ID instead of fetching the CT log list for their names")
	if err := parseFlags(fs, args, stdout, stderr); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return usageErrorf("expected exactly one certificate: a crt.sh id, a SHA-256 fingerprint, a PEM or DER file, or - for stdin")
	}
	if err := checkChoice("output", *output, certOutputs); err != nil {
		return err
	}

	ins := &inspector{client: ct.NewClient(*timeout, 2)}
	der, err := ins.load(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	d, err := ct.Inspect(der)
	if err != nil {
		return fmt.Errorf("can't parse the certificate: %w", err)
	}
	if *output != "pem" && !*noLogs {
		ins.nameLogs(ctx, &d, stderr)
	}
	return writeCert(stdout, *output, d, time.Now())
}

func writeCert(w io.Writer, format string, d ct.Details, now time.Time) error {
	switch format {
	case "pem":
		_, err := io.WriteString(w, d.PEM)
		return err
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	case "text":
		bw := bufio.NewWriter(w)
		for _, f := range d.Fields(now) {
			for i, v := range f.Values {
				label := f.Label
				if i > 0 {
					label = ""
				}
				fmt.Fprintf(bw, "%-15s%s\n", label, v)
			}
		}
		return bw.Flush()
	default:
		return fmt.Errorf("unknown output %q", format)
	}
}
