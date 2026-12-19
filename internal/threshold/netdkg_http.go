package threshold

// HTTP transport and coordinator logic for the networked DKG. The coordinator
// only moves signed envelopes between ASes: it fetches the sender's signed
// envelope from that AS and POSTs it unchanged to the recipient. It never sees
// a private share, and it cannot forge a message because every envelope is
// signed by the sender's Ed25519 identity key.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultNetDKGHTTPTimeout bounds one coordinator-to-AS HTTP call.
	DefaultNetDKGHTTPTimeout = 10 * time.Second

	// maxNetDKGHTTPResponse bounds a response body decoded by the coordinator.
	maxNetDKGHTTPResponse = 2 << 20
)

// NetDKGNodeHealth is the public GET /health response of one dkgd process. It
// carries no session secret and no share.
type NetDKGNodeHealth struct {
	Format   string `json:"format"`
	Status   string `json:"status"`
	Index    uint32 `json:"index"`
	Identity string `json:"identity"`
	Longterm string `json:"longterm"`
	Sessions int    `json:"sessions"`
}

// NetDKGStartAck is a dkgd node's signed acknowledgement that it accepted a
// session manifest. It binds the node index and identity to the session and
// configuration hash, so a coordinator can prove the node joined with exactly
// that manifest.
type NetDKGStartAck struct {
	Format     string `json:"format"`
	SessionID  string `json:"session_id"`
	ConfigHash string `json:"config_hash"`
	Index      uint32 `json:"index"`
	Identity   string `json:"identity"`
	Signature  string `json:"signature"`
}

func netDKGStartAckBytes(a *NetDKGStartAck) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%s",
		netDKGStartAckDomain, a.SessionID, a.ConfigHash, a.Index, a.Identity))
}

// SignNetDKGStartAck builds a signed acceptance of a manifest.
func SignNetDKGStartAck(m *NetDKGManifest, index uint32, priv ed25519.PrivateKey) (*NetDKGStartAck, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key", ErrNetDKGMalformed)
	}
	node, ok := m.Node(index)
	if !ok {
		return nil, fmt.Errorf("%w: index %d is not a session node", ErrNetDKGMalformed, index)
	}
	wantID, err := node.IdentityBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.PublicKey(wantID).Equal(priv.Public()) {
		return nil, fmt.Errorf("%w: identity key does not match manifest node %d", ErrNetDKGSignature, index)
	}
	session, err := m.SessionBytes()
	if err != nil {
		return nil, err
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return nil, err
	}
	a := &NetDKGStartAck{
		Format:     NetDKGStartAckFormat,
		SessionID:  hex.EncodeToString(session),
		ConfigHash: configHash,
		Index:      index,
		Identity:   hex.EncodeToString(wantID),
	}
	a.Signature = hex.EncodeToString(ed25519.Sign(priv, netDKGStartAckBytes(a)))
	return a, nil
}

// Verify checks a start acknowledgement against the manifest.
func (a *NetDKGStartAck) Verify(m *NetDKGManifest) error {
	if a == nil {
		return fmt.Errorf("%w: nil start ack", ErrNetDKGMalformed)
	}
	if a.Format != NetDKGStartAckFormat {
		return fmt.Errorf("%w: unsupported start ack format %q", ErrNetDKGMalformed, a.Format)
	}
	if err := m.Validate(); err != nil {
		return err
	}
	session, err := m.SessionBytes()
	if err != nil {
		return err
	}
	if !strings.EqualFold(a.SessionID, hex.EncodeToString(session)) {
		return fmt.Errorf("%w: start ack is for another session", ErrNetDKGSession)
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(a.ConfigHash, configHash) {
		return fmt.Errorf("%w: start ack is for another configuration", ErrNetDKGSession)
	}
	node, ok := m.Node(a.Index)
	if !ok {
		return fmt.Errorf("%w: start ack index %d is not a node", ErrNetDKGRole, a.Index)
	}
	wantID, err := node.IdentityBytes()
	if err != nil {
		return err
	}
	if !strings.EqualFold(a.Identity, hex.EncodeToString(wantID)) {
		return fmt.Errorf("%w: start ack identity does not match node %d", ErrNetDKGSignature, a.Index)
	}
	sig, err := hex.DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed start ack signature", ErrNetDKGSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(wantID), netDKGStartAckBytes(a), sig) {
		return fmt.Errorf("%w: start ack signature mismatch", ErrNetDKGSignature)
	}
	return nil
}

// NetDKGStatus is the public state of one session on one AS. It exposes
// message counts and phase progress, never a share or scalar.
type NetDKGStatus struct {
	Format                 string   `json:"format"`
	SessionID              string   `json:"session_id"`
	ConfigHash             string   `json:"config_hash"`
	Index                  uint32   `json:"index"`
	Threshold              uint32   `json:"threshold"`
	Phase                  string   `json:"phase"`
	Finalized              bool     `json:"finalized"`
	Error                  string   `json:"error,omitempty"`
	Responded              bool     `json:"responded"`
	Justified              bool     `json:"justified"`
	HasDeal                bool     `json:"has_deal"`
	HasResponse            bool     `json:"has_response"`
	HasJustification       bool     `json:"has_justification"`
	ReceivedDeals          []uint32 `json:"received_deals"`
	ReceivedResponses      []uint32 `json:"received_responses"`
	ReceivedJustifications []uint32 `json:"received_justifications"`
	Rejected               int      `json:"rejected"`
	TranscriptHash         string   `json:"transcript_hash,omitempty"`
}

// NetDKGResultResponse is the public POST /finalize / GET /result response.
// It contains only the transcript; there is no share field.
type NetDKGResultResponse struct {
	Transcript     *NetDKGTranscript `json:"transcript"`
	TranscriptHash string            `json:"transcript_hash"`
}

// NetDKGShareCheck is the public GET /verify response: whether the node's
// private share matches the public commitments. It leaks only a boolean.
type NetDKGShareCheck struct {
	Index          uint32 `json:"index"`
	TranscriptHash string `json:"transcript_hash"`
	Matches        bool   `json:"matches"`
	Qual           bool   `json:"qual"`
}

// NetDKGHTTPError is a non-2xx response from a dkgd node.
type NetDKGHTTPError struct {
	Op     string
	Status int
	Body   string
}

func (e *NetDKGHTTPError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 300 {
		body = body[:300] + "..."
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.Op, e.Status, body)
}

// NetDKGNodeClient talks to one cmd/dkgd process over HTTP.
type NetDKGNodeClient struct {
	BaseURL string
	HTTP    *http.Client
}

// NewNetDKGNodeClient builds a client for baseURL. A nil http.Client gets a
// timeout-bounded default.
func NewNetDKGNodeClient(baseURL string, hc *http.Client) *NetDKGNodeClient {
	if hc == nil {
		hc = &http.Client{Timeout: DefaultNetDKGHTTPTimeout}
	}
	return &NetDKGNodeClient{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: hc}
}

// NetDKGKindEndpoint maps a message kind to its HTTP collection name.
func NetDKGKindEndpoint(kind string) (string, error) {
	switch kind {
	case NetDKGKindDeal:
		return "deals", nil
	case NetDKGKindResponse:
		return "responses", nil
	case NetDKGKindJustification:
		return "justifications", nil
	default:
		return "", fmt.Errorf("%w: unknown message kind %q", ErrNetDKGMalformed, kind)
	}
}

func (c *NetDKGNodeClient) endpoint(path string) string {
	return c.BaseURL + path
}

func (c *NetDKGNodeClient) do(ctx context.Context, op, method, path string, body any, out any, wantStatus int) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%s: marshal request: %w", op, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), reader)
	if err != nil {
		return fmt.Errorf("%s: new request: %w", op, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNetDKGHTTPResponse))
	if err != nil {
		return fmt.Errorf("%s: read response: %w", op, err)
	}
	if resp.StatusCode != wantStatus {
		return &NetDKGHTTPError{Op: op, Status: resp.StatusCode, Body: string(raw)}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s: decode response: %w", op, err)
		}
	}
	return nil
}

// Health calls GET /health.
func (c *NetDKGNodeClient) Health(ctx context.Context) (*NetDKGNodeHealth, error) {
	var out NetDKGNodeHealth
	if err := c.do(ctx, "health "+c.BaseURL, http.MethodGet, "/health", nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// Start calls POST /dkg/start.
func (c *NetDKGNodeClient) Start(ctx context.Context, m *NetDKGManifest) (*NetDKGStartAck, error) {
	var out NetDKGStartAck
	if err := c.do(ctx, "start "+c.BaseURL, http.MethodPost, "/dkg/start", m, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// Outbox fetches the sender's signed envelope for recipient. It returns
// (nil,false,nil) when the sender legitimately has no message of that kind
// (for example no justification was needed).
func (c *NetDKGNodeClient) Outbox(ctx context.Context, sessionID, kind string, recipient uint32) (*NetDKGEnvelope, bool, error) {
	if !ValidNetDKGKind(kind) {
		return nil, false, fmt.Errorf("%w: unknown message kind %q", ErrNetDKGMalformed, kind)
	}
	path := fmt.Sprintf("/dkg/%s/outbox/%s?recipient=%d", url.PathEscape(sessionID), kind, recipient)
	var out NetDKGEnvelope
	op := fmt.Sprintf("outbox %s %s %s->%d", c.BaseURL, kind, sessionID, recipient)
	err := c.do(ctx, op, http.MethodGet, path, nil, &out, http.StatusOK)
	if err != nil {
		var httpErr *NetDKGHTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusNoContent {
			return nil, false, nil
		}
		return nil, false, err
	}
	return &out, true, nil
}

// Deliver POSTs one signed envelope to its recipient's collection endpoint.
func (c *NetDKGNodeClient) Deliver(ctx context.Context, sessionID, kind string, env *NetDKGEnvelope) error {
	collection, err := NetDKGKindEndpoint(kind)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/dkg/%s/%s", url.PathEscape(sessionID), collection)
	op := fmt.Sprintf("deliver %s %s %s from %d", c.BaseURL, kind, sessionID, env.Sender)
	var out struct {
		Accepted bool   `json:"accepted"`
		Kind     string `json:"kind"`
		Sender   uint32 `json:"sender"`
		Received int    `json:"received"`
	}
	if err := c.do(ctx, op, http.MethodPost, path, env, &out, http.StatusOK); err != nil {
		return err
	}
	if !out.Accepted {
		return fmt.Errorf("%s: node did not accept the message", op)
	}
	return nil
}

// Phase triggers respond or justify processing on a node.
func (c *NetDKGNodeClient) Phase(ctx context.Context, sessionID, phase string) (*NetDKGStatus, error) {
	if phase != NetDKGPhaseRespond && phase != NetDKGPhaseJustify {
		return nil, fmt.Errorf("%w: unknown phase %q", ErrNetDKGMalformed, phase)
	}
	path := fmt.Sprintf("/dkg/%s/phase/%s", url.PathEscape(sessionID), phase)
	var out NetDKGStatus
	if err := c.do(ctx, "phase "+phase+" "+c.BaseURL, http.MethodPost, path, nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// Finalize calls POST /dkg/{session}/finalize.
func (c *NetDKGNodeClient) Finalize(ctx context.Context, sessionID string) (*NetDKGResultResponse, error) {
	path := fmt.Sprintf("/dkg/%s/finalize", url.PathEscape(sessionID))
	var out NetDKGResultResponse
	if err := c.do(ctx, "finalize "+c.BaseURL, http.MethodPost, path, nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// Result calls GET /dkg/{session}/result.
func (c *NetDKGNodeClient) Result(ctx context.Context, sessionID string) (*NetDKGResultResponse, error) {
	path := fmt.Sprintf("/dkg/%s/result", url.PathEscape(sessionID))
	var out NetDKGResultResponse
	if err := c.do(ctx, "result "+c.BaseURL, http.MethodGet, path, nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyShare calls GET /dkg/{session}/verify.
func (c *NetDKGNodeClient) VerifyShare(ctx context.Context, sessionID string) (*NetDKGShareCheck, error) {
	path := fmt.Sprintf("/dkg/%s/verify", url.PathEscape(sessionID))
	var out NetDKGShareCheck
	if err := c.do(ctx, "verify "+c.BaseURL, http.MethodGet, path, nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// Status calls GET /dkg/{session}/status.
func (c *NetDKGNodeClient) Status(ctx context.Context, sessionID string) (*NetDKGStatus, error) {
	path := fmt.Sprintf("/dkg/%s/status", url.PathEscape(sessionID))
	var out NetDKGStatus
	if err := c.do(ctx, "status "+c.BaseURL, http.MethodGet, path, nil, &out, http.StatusOK); err != nil {
		return nil, err
	}
	return &out, nil
}

// NetDKGOptions configures a coordinator run.
type NetDKGOptions struct {
	HTTPClient *http.Client
	Logf       func(format string, args ...any)
}

// NetDKGReport is the public outcome of a coordinator run. It contains the
// manifest, reachability, the public transcript, and per-node public status.
// It contains no private share.
type NetDKGReport struct {
	Manifest       *NetDKGManifest                  `json:"manifest"`
	SessionID      string                           `json:"session_id"`
	ConfigHash     string                           `json:"config_hash"`
	Online         []uint32                         `json:"online"`
	Offline        []uint32                         `json:"offline"`
	Finalized      []uint32                         `json:"finalized"`
	Transcript     *NetDKGTranscript                `json:"transcript"`
	TranscriptHash string                           `json:"transcript_hash"`
	Results        map[uint32]*NetDKGResultResponse `json:"results"`
	ShareChecks    map[uint32]*NetDKGShareCheck     `json:"share_checks"`
}

// RunNetDKG drives one complete networked Pedersen DKG:
//
//  1. health-check every AS and require at least threshold reachable nodes;
//  2. POST the manifest to each reachable AS (each signs an ack and generates
//     its deals);
//  3. all-to-all deal exchange: fetch each sender's signed deal envelope for
//     each recipient and POST it unchanged to that recipient;
//  4. trigger respond, exchange responses;
//  5. trigger justify, exchange justifications if any;
//  6. finalize on every reachable AS, compare transcript hashes, and verify
//     that every node's private share matches the public commitments.
//
// With one of three ASes offline, three configured nodes and threshold 2 leave
// a 2-node QUAL and the DKG completes. With fewer than threshold nodes online
// it fails before any session starts; with a finalize quorum below threshold it
// fails with the per-node failures.
func RunNetDKG(ctx context.Context, m *NetDKGManifest, opts *NetDKGOptions) (*NetDKGReport, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if opts == nil {
		opts = &NetDKGOptions{}
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: DefaultNetDKGHTTPTimeout}
	}
	sessionID := m.SessionID
	configHash, err := m.ConfigHash()
	if err != nil {
		return nil, err
	}
	report := &NetDKGReport{
		Manifest:    m,
		SessionID:   strings.ToLower(sessionID),
		ConfigHash:  configHash,
		Results:     make(map[uint32]*NetDKGResultResponse),
		ShareChecks: make(map[uint32]*NetDKGShareCheck),
	}
	clients := make(map[uint32]*NetDKGNodeClient, len(m.Nodes))
	for _, n := range m.Nodes {
		clients[n.Index] = NewNetDKGNodeClient(n.URL, hc)
	}

	var online []uint32
	for _, n := range m.SortedNodes() {
		h, err := clients[n.Index].Health(ctx)
		if err != nil {
			report.Offline = append(report.Offline, n.Index)
			logf("netdkg: AS %d at %s is offline: %v", n.Index, n.URL, err)
			continue
		}
		if h.Status != "ok" {
			return nil, fmt.Errorf("netdkg: AS %d health status %q", n.Index, h.Status)
		}
		wantID, err := n.IdentityBytes()
		if err != nil {
			return nil, err
		}
		if h.Index != n.Index || !strings.EqualFold(h.Identity, hex.EncodeToString(wantID)) {
			return nil, fmt.Errorf("netdkg: AS at %s reports index=%d identity=%s, manifest wants index=%d identity=%s",
				n.URL, h.Index, h.Identity, n.Index, hex.EncodeToString(wantID))
		}
		online = append(online, n.Index)
	}
	sort.Slice(online, func(i, j int) bool { return online[i] < online[j] })
	if len(online) < int(m.Threshold) {
		return nil, fmt.Errorf("netdkg: quorum unavailable: %d of %d AS nodes reachable (online=%v offline=%v), threshold %d",
			len(online), len(m.Nodes), online, report.Offline, m.Threshold)
	}
	report.Online = append([]uint32(nil), online...)
	logf("netdkg: session=%s threshold=%d online=%v offline=%v", sessionID, m.Threshold, online, report.Offline)

	// Round 0: start the session on every reachable AS. Each node signs its
	// acceptance and generates its deal bundle locally.
	for _, idx := range online {
		ack, err := clients[idx].Start(ctx, m)
		if err != nil {
			return nil, fmt.Errorf("netdkg: start AS %d: %w", idx, err)
		}
		if err := ack.Verify(m); err != nil {
			return nil, fmt.Errorf("netdkg: AS %d start ack: %w", idx, err)
		}
		if ack.Index != idx {
			return nil, fmt.Errorf("netdkg: AS %d returned ack for index %d", idx, ack.Index)
		}
	}

	// Round 1: all-to-all deals.
	if err := exchangeNetDKGRound(ctx, clients, online, sessionID, NetDKGKindDeal, logf); err != nil {
		return nil, err
	}

	// Round 2: every AS processes the deals it received (complaining about any
	// missing dealer) and exposes its signed response.
	if err := driveNetDKGPhase(ctx, clients, online, sessionID, NetDKGPhaseRespond, logf); err != nil {
		return nil, err
	}
	if err := exchangeNetDKGRound(ctx, clients, online, sessionID, NetDKGKindResponse, logf); err != nil {
		return nil, err
	}

	// Round 3: process responses; an offline dealer leaves a complaint, so the
	// online ASes produce justifications for the missing share holder.
	if err := driveNetDKGPhase(ctx, clients, online, sessionID, NetDKGPhaseJustify, logf); err != nil {
		return nil, err
	}
	if err := exchangeNetDKGRound(ctx, clients, online, sessionID, NetDKGKindJustification, logf); err != nil {
		return nil, err
	}

	// Round 4: finalize. Each AS computes and persists only its own share.
	var failures []string
	for _, idx := range online {
		res, err := clients[idx].Finalize(ctx, sessionID)
		if err != nil {
			failures = append(failures, fmt.Sprintf("AS %d: %v", idx, err))
			logf("netdkg: AS %d did not finalize: %v", idx, err)
			continue
		}
		if res.Transcript == nil {
			failures = append(failures, fmt.Sprintf("AS %d: empty transcript", idx))
			continue
		}
		if err := res.Transcript.MatchesManifest(m); err != nil {
			return nil, fmt.Errorf("netdkg: AS %d transcript does not match the manifest: %w", idx, err)
		}
		hash, err := res.Transcript.HashHex()
		if err != nil {
			return nil, fmt.Errorf("netdkg: AS %d transcript: %w", idx, err)
		}
		if !strings.EqualFold(res.TranscriptHash, hash) {
			return nil, fmt.Errorf("netdkg: AS %d transcript hash %s != recomputed %s", idx, res.TranscriptHash, hash)
		}
		if report.Transcript == nil {
			report.Transcript = res.Transcript
			report.TranscriptHash = hash
		} else if !strings.EqualFold(report.TranscriptHash, hash) {
			return nil, fmt.Errorf("netdkg: AS %d finalized a different transcript (%s != %s)", idx, hash, report.TranscriptHash)
		}
		report.Results[idx] = res
		report.Finalized = append(report.Finalized, idx)
	}
	if len(report.Finalized) < int(m.Threshold) {
		return nil, fmt.Errorf("netdkg: quorum did not finalize: %d of %d AS nodes (threshold %d); failures: %s",
			len(report.Finalized), len(online), m.Threshold, strings.Join(failures, "; "))
	}

	// Every finalized AS must hold a valid Feldman share for its index. This
	// asks the node itself to check its private share against the public
	// transcript; only a boolean crosses the network.
	for _, idx := range report.Finalized {
		check, err := clients[idx].VerifyShare(ctx, sessionID)
		if err != nil {
			return nil, fmt.Errorf("netdkg: verify share at AS %d: %w", idx, err)
		}
		if !check.Matches {
			return nil, fmt.Errorf("netdkg: AS %d private share does not match the public commitments", idx)
		}
		if !strings.EqualFold(check.TranscriptHash, report.TranscriptHash) {
			return nil, fmt.Errorf("netdkg: AS %d verified a different transcript", idx)
		}
		report.ShareChecks[idx] = check
	}
	sort.Slice(report.Finalized, func(i, j int) bool { return report.Finalized[i] < report.Finalized[j] })
	logf("netdkg: finalized=%v transcript_hash=%s qual=%v", report.Finalized, report.TranscriptHash, report.Transcript.Qual)
	return report, nil
}

func driveNetDKGPhase(ctx context.Context, clients map[uint32]*NetDKGNodeClient, online []uint32, sessionID, phase string, logf func(string, ...any)) error {
	for _, idx := range online {
		if _, err := clients[idx].Phase(ctx, sessionID, phase); err != nil {
			return fmt.Errorf("netdkg: AS %d %s phase: %w", idx, phase, err)
		}
	}
	logf("netdkg: %s phase done", phase)
	return nil
}

func exchangeNetDKGRound(ctx context.Context, clients map[uint32]*NetDKGNodeClient, online []uint32, sessionID, kind string, logf func(string, ...any)) error {
	delivered := 0
	for _, sender := range online {
		for _, recipient := range online {
			if sender == recipient {
				continue
			}
			env, ok, err := clients[sender].Outbox(ctx, sessionID, kind, recipient)
			if err != nil {
				return fmt.Errorf("netdkg: fetch %s from AS %d for AS %d: %w", kind, sender, recipient, err)
			}
			if !ok {
				continue
			}
			if err := clients[recipient].Deliver(ctx, sessionID, kind, env); err != nil {
				return fmt.Errorf("netdkg: deliver %s from AS %d to AS %d: %w", kind, sender, recipient, err)
			}
			delivered++
		}
	}
	logf("netdkg: %s round delivered %d envelopes", kind, delivered)
	return nil
}
