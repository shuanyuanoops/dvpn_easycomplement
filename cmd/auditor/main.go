// Command auditor independently verifies the three per-link receipt ledgers of
// a matrix run and emits a signed audit report for chain settlement.
//
// It is intentionally a separate process with a separate Ed25519 key. It does
// not talk to the client, the relays or the exit, and it never receives a
// sender/receiver private key: its only inputs are the JSONL receipt ledgers
// written by the senders. The report is a signed statement that those ledgers
// are internally consistent, not proof that packets physically arrived.
//
// Typical use:
//
//	auditor -session matrix -l0 receipts-client.jsonl \
//	        -l1 receipts-pos0.jsonl -l2 receipts-pos1.jsonl \
//	        -key auditor.key -out audit.json
//	chainclient -cmd settle ... -audit audit.json -auditor-pub auditor.key.pub
//
// A FAIL report is still signed and written, so a rejected run leaves a
// verifiable diagnostic. The process exits 1 on FAIL and 2 on usage errors.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dvpn-sim/internal/linkmeter"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	session := fs.String("session", "", "run session used in link_id = session/position")
	l0 := fs.String("l0", "", "L0 ledger: client -> position 0")
	l1 := fs.String("l1", "", "L1 ledger: position 0 -> position 1")
	l2 := fs.String("l2", "", "L2 ledger: position 1 -> position 2")
	keyPath := fs.String("key", "", "auditor Ed25519 key file (hex seed or private key); empty = fresh ephemeral key")
	out := fs.String("out", "", "signed audit report JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor: "+format+"\n", a...)
		return 2
	}
	if *session == "" {
		return usage("-session is required")
	}
	paths := [3]string{*l0, *l1, *l2}
	for i, p := range paths {
		if p == "" {
			return usage("-l%d is required", i)
		}
	}
	if *out == "" {
		return usage("-out is required")
	}

	key, err := auditorKey(*keyPath)
	if err != nil {
		return usage("%v", err)
	}
	fmt.Fprintf(stdout, "auditor: pub=%x", key.Pub)
	if *keyPath == "" {
		fmt.Fprint(stdout, " (ephemeral key, no -key)")
	}
	fmt.Fprintln(stdout)

	report := linkmeter.VerifyLedgers(*session, paths, timeNow())
	if err := report.Sign(key.Priv); err != nil {
		fmt.Fprintf(stderr, "auditor: sign report: %v\n", err)
		return 2
	}
	hash, err := report.Hash()
	if err != nil {
		fmt.Fprintf(stderr, "auditor: hash report: %v\n", err)
		return 2
	}

	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "auditor: encode report: %v\n", err)
		return 2
	}
	body = append(body, '\n')
	if err := os.WriteFile(*out, body, 0o600); err != nil {
		fmt.Fprintf(stderr, "auditor: write %s: %v\n", *out, err)
		return 2
	}

	for _, link := range report.Links {
		fmt.Fprintf(stdout, "link=%s status=%s bytes=%d packets=%d seq=%d..%d\n",
			link.LinkID, link.Status, link.Bytes, link.Packets, link.FirstSeq, link.LastSeq)
		if link.Error != "" {
			fmt.Fprintf(stdout, "link=%s error=%s\n", link.LinkID, link.Error)
		}
	}
	fmt.Fprintf(stdout, "auditor: status=%s session=%s links=%d bytes=%d packets=%d match=%v hash=%s out=%s\n",
		report.Status, report.Session, len(report.Links),
		report.Totals.Bytes, report.Totals.Packets, report.Totals.Match, hash, *out)
	if report.Status != linkmeter.AuditPass {
		fmt.Fprintf(stderr, "auditor: FAIL (signed report written to %s)\n", *out)
		return 1
	}
	return 0
}

func auditorKey(path string) (linkmeter.Key, error) {
	if path == "" {
		key, err := linkmeter.GenerateKey()
		if err != nil {
			return linkmeter.Key{}, err
		}
		return key, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("read auditor key %q: %w", path, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return linkmeter.Key{}, fmt.Errorf("auditor key %q is not hex: %w", path, err)
	}
	key, err := linkmeter.KeyFromSeed(raw)
	if err != nil {
		return linkmeter.Key{}, err
	}
	return key, nil
}

// timeNow is a variable so tests can pin the report timestamp if needed.
var timeNow = func() time.Time { return time.Now() }
