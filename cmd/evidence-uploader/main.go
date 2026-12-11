// Command evidence-uploader is the standalone, best-effort node-side uploader
// for Stage-1 evidence collection.
//
// It is deliberately a separate process: the matrixlab data plane does not
// import internal/evidence, so a missing collector can never delay forwarding.
// The uploader reads the ledgers a node already wrote (or a session event /
// manifest) and submits copies with application-layer Ed25519 signatures.
//
// Modes:
//
//	evidence-uploader upload   -server URL -participant node.json -kind receipt -file ledger.jsonl
//	evidence-uploader upload   -server URL -participant node.json -kind receipt -file ledger.jsonl -watch
//	evidence-uploader event    -participant client.json -session matrix -epoch 1 -event START
//	evidence-uploader query    -server URL -participant node.json -session matrix
//	evidence-uploader registry -out nodes.json -participant client:client.json -participant relay:relay-a.json
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/evidence"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: evidence-uploader upload|query|event|registry ...")
		return 2
	}
	switch args[0] {
	case "upload":
		return runUpload(args[1:])
	case "query":
		return runQuery(args[1:])
	case "event":
		return runEvent(args[1:])
	case "registry":
		return runRegistry(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "evidence-uploader: unknown mode %q\n", args[0])
		return 2
	}
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// keyFlags are the three ways to give the uploader a node key.
type keyFlags struct {
	keyHex      *string
	keyFile     *string
	participant *string
	nodeID      *string
}

func addKeyFlags(fs *flag.FlagSet) keyFlags {
	return keyFlags{
		keyHex:      fs.String("key", "", "Ed25519 private key hex (32-byte seed or 64-byte key)"),
		keyFile:     fs.String("key-file", "", "file containing the Ed25519 private key hex"),
		participant: fs.String("participant", "", "participant/relay/client JSON with receipt_priv"),
		nodeID:      fs.String("node-id", "", "registered node id (default: hex public key)"),
	}
}

func (k keyFlags) load() (ed25519.PrivateKey, string, error) {
	var key ed25519.PrivateKey
	var err error
	switch {
	case *k.participant != "":
		key, err = participantKey(*k.participant)
	case *k.keyFile != "":
		b, readErr := os.ReadFile(*k.keyFile)
		if readErr != nil {
			return nil, "", fmt.Errorf("read key file: %w", readErr)
		}
		key, err = keyFromHex(strings.TrimSpace(string(b)))
	case *k.keyHex != "":
		key, err = keyFromHex(*k.keyHex)
	default:
		return nil, "", fmt.Errorf("one of -participant, -key-file or -key is required")
	}
	if err != nil {
		return nil, "", err
	}
	nodeID := evidence.EncodeKey(key.Public().(ed25519.PublicKey))
	if *k.nodeID != "" {
		nodeID = *k.nodeID
	}
	return key, nodeID, nil
}

func keyFromHex(s string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("key is not hex: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(append([]byte(nil), raw...)), nil
	default:
		return nil, fmt.Errorf("key is %d bytes, want %d or %d", len(raw), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// participantFile is the subset of a matrixlab client/relay file this tool
// needs. encoding/json decodes the base64 []byte fields.
type participantFile struct {
	Label       string `json:"label"`
	ReceiptPriv []byte `json:"receipt_priv"`
	ReceiptPub  []byte `json:"receipt_pub"`
}

func readParticipant(path string) (participantFile, error) {
	var p participantFile
	b, err := os.ReadFile(path)
	if err != nil {
		return p, fmt.Errorf("read participant %q: %w", path, err)
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("decode participant %q: %w", path, err)
	}
	if len(p.ReceiptPriv) != ed25519.SeedSize {
		return p, fmt.Errorf("participant %q has no 32-byte receipt_priv", path)
	}
	return p, nil
}

func participantKey(path string) (ed25519.PrivateKey, error) {
	p, err := readParticipant(path)
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(p.ReceiptPriv)
	if len(p.ReceiptPub) == ed25519.PublicKeySize &&
		!ed25519.PublicKey(p.ReceiptPub).Equal(key.Public()) {
		return nil, fmt.Errorf("participant %q receipt_pub does not match receipt_priv", path)
	}
	return key, nil
}

func normalizeServer(s string) string {
	if !strings.Contains(s, "://") {
		return "http://" + s
	}
	return s
}

func runUpload(args []string) int {
	fs := flag.NewFlagSet("evidence-uploader upload", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	server := fs.String("server", "", "collector base URL, e.g. http://127.0.0.1:19190 (required)")
	kind := fs.String("kind", "", "evidence kind: receipt|exit-meter|manifest|session-event (required)")
	var files stringList
	fs.Var(&files, "file", "evidence file (repeatable; receipt files are JSONL)")
	watch := fs.Bool("watch", false, "poll the files and upload new content until SIGINT/SIGTERM")
	poll := fs.Duration("poll", 500*time.Millisecond, "watch poll interval")
	timeout := fs.Duration("timeout", 3*time.Second, "one upload attempt timeout")
	retries := fs.Int("retries", 2, "additional upload attempts (default 2 = 3 attempts)")
	queue := fs.Int("queue", 64, "bounded asynchronous upload queue")
	requireAll := fs.Bool("require-all", false, "exit non-zero if any copy failed or was dropped")
	keys := addKeyFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || *kind == "" || len(files) == 0 {
		fmt.Fprintln(os.Stderr, "evidence-uploader upload: -server, -kind and at least one -file are required")
		return 2
	}
	typ, err := parseKind(*kind)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader upload: %v\n", err)
		return 2
	}
	key, nodeID, err := keys.load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader upload: %v\n", err)
		return 2
	}
	u, err := evidence.NewUploader(evidence.UploadConfig{
		BaseURL: normalizeServer(*server), Key: key, NodeID: nodeID,
		Timeout: *timeout, Retries: *retries, QueueSize: *queue,
		Logf: func(format string, a ...any) {
			fmt.Fprintf(os.Stderr, "evidence-uploader: "+format+"\n", a...)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader upload: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	u.Start(ctx)

	seen := map[string]bool{}
	failed := 0
	scan := func() {
		for _, path := range files {
			n, bad := scanFile(u, typ, path, seen)
			failed += bad
			if n > 0 {
				fmt.Fprintf(os.Stderr, "evidence-uploader: queued %d new %s item(s) from %s\n", n, typ, path)
			}
		}
	}
	scan()
	if *watch {
		ticker := time.NewTicker(*poll)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				u.Close()
				u.Wait()
				return uploadExit(u, failed, *requireAll)
			case <-ticker.C:
				scan()
			}
		}
	}
	u.Close()
	u.Wait()
	return uploadExit(u, failed, *requireAll)
}

func uploadExit(u *evidence.Uploader, failed int, requireAll bool) int {
	st := u.Stats()
	fmt.Fprintf(os.Stdout, "evidence-uploader: node=%s delivered=%d duplicates=%d failed=%d dropped=%d conflicts=%d\n",
		u.NodeID(), st.Delivered, st.Duplicates, st.Failed, st.Dropped, st.Conflicts)
	if requireAll && (failed > 0 || st.Failed > 0 || st.Dropped > 0 || st.Conflicts > 0) {
		return 1
	}
	return 0
}

func parseKind(s string) (evidence.EvidenceType, error) {
	switch strings.ToLower(s) {
	case "receipt", "batchreceipt", "batch-receipt":
		return evidence.TypeBatchReceipt, nil
	case "exit-meter", "exitmeter":
		return evidence.TypeExitMeter, nil
	case "manifest":
		return evidence.TypeManifest, nil
	case "session-event", "event":
		return evidence.TypeSessionEvent, nil
	default:
		return "", fmt.Errorf("unknown -kind %q", s)
	}
}

// scanFile enqueues every new item in one file and returns (queued, invalid).
func scanFile(u *evidence.Uploader, typ evidence.EvidenceType, path string, seen map[string]bool) (int, int) {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader: read %s: %v\n", path, err)
		return 0, 1
	}
	var bodies [][]byte
	if typ == evidence.TypeBatchReceipt {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				bodies = append(bodies, []byte(line))
			}
		}
	} else {
		if len(strings.TrimSpace(string(b))) > 0 {
			bodies = append(bodies, b)
		}
	}
	queued, invalid := 0, 0
	for _, body := range bodies {
		p, err := evidence.ParseEvidence(typ, body)
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader: %s: %v\n", path, err)
			invalid++
			continue
		}
		if seen[p.BodyHash] {
			continue
		}
		seen[p.BodyHash] = true
		if u.Enqueue(typ, p.Body) {
			queued++
		}
	}
	return queued, invalid
}

func runQuery(args []string) int {
	fs := flag.NewFlagSet("evidence-uploader query", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	server := fs.String("server", "", "collector base URL (required)")
	session := fs.String("session", "", "session id (required)")
	epoch := fs.Int64("epoch", 0, "optional epoch filter")
	link := fs.String("link", "", "optional link id filter")
	direction := fs.String("direction", "", "optional direction filter")
	out := fs.String("out", "", "write the JSON response here (default stdout)")
	timeout := fs.Duration("timeout", 5*time.Second, "request timeout")
	keys := addKeyFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || *session == "" {
		fmt.Fprintln(os.Stderr, "evidence-uploader query: -server and -session are required")
		return 2
	}
	key, nodeID, err := keys.load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader query: %v\n", err)
		return 2
	}
	u, err := evidence.NewUploader(evidence.UploadConfig{
		BaseURL: normalizeServer(*server), Key: key, NodeID: nodeID, Timeout: *timeout,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader query: %v\n", err)
		return 2
	}
	path := evidence.PathSessionBase + url.PathEscape(*session)
	q := url.Values{}
	if *epoch != 0 {
		q.Set("epoch", fmt.Sprintf("%d", *epoch))
	}
	if *link != "" {
		q.Set("link", *link)
	}
	if *direction != "" {
		q.Set("direction", *direction)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	body, err := u.Get(ctx, path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader query: %v\n", err)
		if len(body) > 0 {
			os.Stdout.Write(body)
		}
		return 1
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader query: write %s: %v\n", *out, err)
			return 1
		}
		return 0
	}
	os.Stdout.Write(body)
	return 0
}

func runEvent(args []string) int {
	fs := flag.NewFlagSet("evidence-uploader event", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	server := fs.String("server", "", "collector base URL (optional if -out is set)")
	session := fs.String("session", "", "session id (required)")
	flow := fs.String("flow", "", "flow id (default: session)")
	epoch := fs.Int64("epoch", 0, "epoch (required)")
	event := fs.String("event", "", "START|CLOSE|ERROR (required)")
	eventID := fs.String("event-id", "", "event id (default: content-derived)")
	reason := fs.String("reason", "", "short reason label (no payload/destination)")
	at := fs.String("at", "", "event time RFC3339Nano (default: now)")
	out := fs.String("out", "", "write the signed event JSON here")
	timeout := fs.Duration("timeout", 3*time.Second, "upload timeout")
	keys := addKeyFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *session == "" || *epoch <= 0 || *event == "" {
		fmt.Fprintln(os.Stderr, "evidence-uploader event: -session, -epoch and -event are required")
		return 2
	}
	if *flow == "" {
		*flow = *session
	}
	key, nodeID, err := keys.load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader event: %v\n", err)
		return 2
	}
	when := time.Now().UTC()
	if *at != "" {
		when, err = time.Parse(time.RFC3339Nano, *at)
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader event: -at: %v\n", err)
			return 2
		}
	}
	if *eventID == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("dvpn-session-event-id-v1\x00%s\x00%d\x00%s\x00%d",
			*session, *epoch, strings.ToUpper(*event), when.UnixNano())))
		*eventID = hex.EncodeToString(sum[:])
	}
	ev := evidence.SessionEvent{
		Version: evidence.Version,
		EventID: *eventID,
		Session: *session,
		FlowID:  *flow,
		Epoch:   *epoch,
		Event:   strings.ToUpper(*event),
		At:      evidence.FormatTime(when),
		Reason:  *reason,
	}
	if err := ev.Sign(key); err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader event: %v\n", err)
		return 2
	}
	if ev.NodeID != nodeID {
		fmt.Fprintf(os.Stderr, "evidence-uploader event: -node-id %s does not match the signing key\n", nodeID)
		return 2
	}
	body, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader event: %v\n", err)
		return 2
	}
	if *out != "" {
		if err := os.WriteFile(*out, append(body, '\n'), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader event: write %s: %v\n", *out, err)
			return 2
		}
	}
	if *server != "" {
		u, err := evidence.NewUploader(evidence.UploadConfig{
			BaseURL: normalizeServer(*server), Key: key, NodeID: nodeID, Timeout: *timeout,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader event: %v\n", err)
			return 2
		}
		if err := u.UploadNow(context.Background(), evidence.TypeSessionEvent, body); err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader event: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(os.Stdout, "evidence-uploader: event=%s session=%s epoch=%d node=%s out=%s\n",
		ev.Event, ev.Session, ev.Epoch, ev.NodeID, *out)
	return 0
}

func runRegistry(args []string) int {
	fs := flag.NewFlagSet("evidence-uploader registry", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "registry JSON output (required)")
	var participants stringList
	fs.Var(&participants, "participant", "role:participant.json (repeatable; role=client|relay|exit)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || len(participants) == 0 {
		fmt.Fprintln(os.Stderr, "evidence-uploader registry: -out and at least one -participant role:path are required")
		return 2
	}
	type node struct {
		NodeID string   `json:"node_id"`
		Pub    string   `json:"pub"`
		Roles  []string `json:"roles,omitempty"`
	}
	reg := struct {
		Nodes []node `json:"nodes"`
	}{}
	seen := map[string]bool{}
	for _, spec := range participants {
		role, path, ok := strings.Cut(spec, ":")
		if !ok || role == "" || path == "" {
			fmt.Fprintf(os.Stderr, "evidence-uploader registry: bad -participant %q (want role:path)\n", spec)
			return 2
		}
		key, err := participantKey(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence-uploader registry: %v\n", err)
			return 1
		}
		id := evidence.EncodeKey(key.Public().(ed25519.PublicKey))
		if seen[id] {
			fmt.Fprintf(os.Stderr, "evidence-uploader registry: duplicate node %s\n", id)
			return 1
		}
		seen[id] = true
		reg.Nodes = append(reg.Nodes, node{NodeID: id, Pub: id, Roles: []string{role}})
	}
	body, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader registry: %v\n", err)
		return 2
	}
	if err := os.WriteFile(*out, append(body, '\n'), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "evidence-uploader registry: write %s: %v\n", *out, err)
		return 2
	}
	fmt.Fprintf(os.Stdout, "evidence-uploader: registry nodes=%d out=%s\n", len(reg.Nodes), *out)
	return 0
}
