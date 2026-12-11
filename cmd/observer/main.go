// Command observer is the Stage 2 independent observer deployed at an exit.
//
// It is a separate process with a separate Ed25519 identity. It never reads
// ExitMeter memory and never sits in the forwarding path. It observes two
// distinct kernel counter sources through sysfs:
//
//	-tun     exit TUN interface counters (logical IP packets)
//	-public  exit public/egress interface counters (interface-wide host traffic)
//
// Every interval it emits four signed window reports (two points x FORWARD and
// REVERSE; the TUN counter names are inverted relative to the exit's write/read
// direction because they are named from the kernel's viewpoint), appends them
// to a JSONL file, and serves them over HTTP:
//
//	GET  /health       observer identity and evidence mode
//	POST /v1/report    ingest a report signed by this observer
//	GET  /v1/report    query stored reports
//
// The reports are advisory evidence only. They are not settlement inputs and
// do not claim session-level correlation. The observer uses sysfs counters, not
// packet capture, so capture-drop counts are unavailable and the report says
// so explicitly. Stopping this process has no effect on forwarding because no
// forwarding process depends on it.
//
// Typical use:
//
//	observer -tun dvpn0 -public eth0 -key observer.key \
//	         -jsonl observer-reports.jsonl -listen 127.0.0.1:8089
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/observer"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "report-pub" {
		return runReportPub(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("observer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8089", "HTTP listen address")
	tunIface := fs.String("tun", "", "exit TUN interface to observe (required)")
	publicIface := fs.String("public", "", "exit public/egress interface to observe (required)")
	interval := fs.Duration("interval", 10*time.Second, "observation window length")
	keyPath := fs.String("key", "observer.key", "independent observer Ed25519 key file (hex seed; created 0600 if missing)")
	jsonlPath := fs.String("jsonl", "observer-reports.jsonl", "append-only signed report JSONL file")
	observerID := fs.String("id", "exit-observer", "observer identity label")
	sysfsRoot := fs.String("sysfs-root", observer.DefaultSysfsRoot, "sysfs network class root (testing override)")
	showVersion := fs.Bool("version", false, "print report schema version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "observer report_version=%d evidence=%s\n",
			observer.Version, observer.EvidenceSysfsCounters)
		return 0
	}

	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "observer: "+format+"\n", a...)
		return 2
	}
	if *tunIface == "" {
		return usageErr("-tun is required")
	}
	if *publicIface == "" {
		return usageErr("-public is required")
	}
	if *tunIface == *publicIface {
		return usageErr("-tun and -public must name different interfaces")
	}
	if strings.TrimSpace(*observerID) == "" {
		return usageErr("-id is required")
	}
	if *interval <= 0 {
		return usageErr("-interval must be positive")
	}
	if *keyPath == "" {
		return usageErr("-key is required")
	}
	if *jsonlPath == "" {
		return usageErr("-jsonl is required")
	}

	logf := func(format string, a ...any) {
		fmt.Fprintf(stderr, "observer: "+format+"\n", a...)
	}

	key, err := observer.LoadOrCreateKey(*keyPath)
	if err != nil {
		logf("%v", err)
		return 2
	}
	store, err := observer.OpenStore(*jsonlPath)
	if err != nil {
		logf("%v", err)
		return 2
	}
	defer store.Close()

	collector, err := observer.NewCollector(*observerID, observer.SysfsReader{Root: *sysfsRoot}, []observer.Target{
		{Point: observer.PointExitTUN, Interface: *tunIface},
		{Point: observer.PointExitPublic, Interface: *publicIface},
	})
	if err != nil {
		logf("%v", err)
		return 2
	}
	server, err := observer.NewServer(observer.ServerConfig{
		ObserverID: *observerID,
		PublicKey:  key.Public,
		Store:      store,
		Started:    time.Now(),
		LastError:  collector.LastError,
	})
	if err != nil {
		logf("%v", err)
		return 2
	}

	// Establish the baseline before serving. A failed baseline produces
	// UNAVAILABLE reports and does not prevent the observer from running.
	emit(stderr, *observerID, key, store, collector.Collect(time.Now().UnixNano()))

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logf("listen %s: %v", *listen, err)
		return 1
	}
	httpServer := &http.Server{
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(ln) }()

	fmt.Fprintf(stdout,
		"observer: id=%s version=%d pub=%x tun=%s public=%s interval=%s listen=%s jsonl=%s evidence=%s capture=unavailable\n",
		*observerID, observer.Version, key.Public, *tunIface, *publicIface,
		interval.String(), *listen, *jsonlPath, observer.EvidenceSysfsCounters)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpServer.Shutdown(shutdownCtx)
			cancel()
			logf("stopped")
			return 0
		case err := <-serveErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logf("http server: %v", err)
				return 1
			}
			return 0
		case <-ticker.C:
			emit(stderr, *observerID, key, store, collector.Collect(time.Now().UnixNano()))
		}
	}
}

// runReportPub derives the observer's Ed25519 public key from a signed report
// JSONL file and checks that at least one valid OBSERVED window is present.
//
// This is the E2E trust-anchor bridge: the auditor is pinned with the key that
// the observer actually signed reports with, never with a key read from the
// observer's private-key file. Every report in the file must share that key and
// verify (structure, sample hash, report hash, signature); a tampered or mixed
// file fails. Verifying under the embedded key is only a self-consistency
// check here; the auditor re-verifies against the pinned hex key, and an
// observer report is never a settlement input.
func runReportPub(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("observer report-pub", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonlPath := fs.String("jsonl", "", "signed observer report JSONL file (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *jsonlPath == "" {
		fmt.Fprintln(stderr, "observer report-pub: -jsonl is required")
		return 2
	}
	data, err := os.ReadFile(*jsonlPath)
	if err != nil {
		fmt.Fprintf(stderr, "observer report-pub: read %s: %v\n", *jsonlPath, err)
		return 1
	}
	if len(bytes.TrimSpace(data)) == 0 {
		fmt.Fprintf(stderr, "observer report-pub: %s contains no observer report\n", *jsonlPath)
		return 1
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var reports []observer.Report
	for {
		var report observer.Report
		if err := dec.Decode(&report); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			fmt.Fprintf(stderr, "observer report-pub: decode %s: %v\n", *jsonlPath, err)
			return 1
		}
		reports = append(reports, report)
	}
	if len(reports) == 0 {
		fmt.Fprintf(stderr, "observer report-pub: %s contains no observer report\n", *jsonlPath)
		return 1
	}
	// Establish the single reported identity first. A file with reports from
	// two keys cannot be pinned as one observer.
	var pub ed25519.PublicKey
	for i, report := range reports {
		if len(report.ObserverPub) != ed25519.PublicKeySize {
			fmt.Fprintf(stderr, "observer report-pub: report %d has no 32-byte observer_pub\n", i+1)
			return 1
		}
		if pub == nil {
			pub = ed25519.PublicKey(append([]byte(nil), report.ObserverPub...))
			continue
		}
		if !bytes.Equal(pub, report.ObserverPub) {
			fmt.Fprintf(stderr, "observer report-pub: report %d uses observer_pub %x, not %x\n",
				i+1, report.ObserverPub, pub)
			return 1
		}
	}
	observed := 0
	for i, report := range reports {
		if err := report.Verify(pub); err != nil {
			fmt.Fprintf(stderr, "observer report-pub: report %d does not verify: %v\n", i+1, err)
			return 1
		}
		if report.Status == observer.StatusObserved {
			observed++
		}
	}
	if observed == 0 {
		fmt.Fprintf(stderr, "observer report-pub: %s has no valid OBSERVED report (%d reports)\n", *jsonlPath, len(reports))
		return 1
	}
	fmt.Fprintf(stdout, "observer_report: reports=%d valid=%d observed=%d pub=%s jsonl=%s\n",
		len(reports), len(reports), observed, hex.EncodeToString(pub), *jsonlPath)
	return 0
}

// emit builds, signs and stores the window reports. A failure to persist one
// report is logged and does not stop observation or any other process.
func emit(stderr io.Writer, observerID string, key observer.Key, store *observer.Store, samples []observer.Sample) {
	stored, duplicates, unavailable := 0, 0, 0
	for _, sample := range samples {
		if sample.Status == observer.StatusUnavailable {
			unavailable++
		}
		report, err := sample.BuildReport(observerID)
		if err != nil {
			fmt.Fprintf(stderr, "observer: build report: %v\n", err)
			continue
		}
		if err := report.Sign(key.Private); err != nil {
			fmt.Fprintf(stderr, "observer: sign report: %v\n", err)
			continue
		}
		inserted, err := store.Append(report)
		if err != nil {
			fmt.Fprintf(stderr, "observer: store report: %v\n", err)
			continue
		}
		if inserted {
			stored++
		} else {
			duplicates++
		}
	}
	if len(samples) > 0 {
		fmt.Fprintf(stderr, "observer: window reports=%d stored=%d duplicate=%d unavailable=%d\n",
			len(samples), stored, duplicates, unavailable)
	}
}
