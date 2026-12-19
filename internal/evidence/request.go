package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// HTTP headers carrying the application-layer request signature. The request is
// authenticated even when it arrives over plain HTTP; TLS is recommended for
// confidentiality but is not the identity check.
const (
	HeaderNode      = "X-Evidence-Node"
	HeaderTimestamp = "X-Evidence-Timestamp"
	HeaderNonce     = "X-Evidence-Nonce"
	HeaderRequestID = "X-Evidence-Request-Id"
	HeaderSignature = "X-Evidence-Signature"
)

const requestDomain = "dvpn-evidence-request-v1"

// RequestMessage is the exact byte string an evidence request signs. It binds
// the HTTP method, path (without query), body hash, timestamp, single-use nonce
// and request id. A proxy cannot move the request to another endpoint or body.
func RequestMessage(method, path string, body []byte, timestamp, nonce, requestID string) []byte {
	sum := sha256.Sum256(body)
	var b strings.Builder
	b.WriteString(requestDomain)
	b.WriteByte('\n')
	b.WriteString(strings.ToUpper(method))
	b.WriteByte('\n')
	b.WriteString(path)
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(sum[:]))
	b.WriteByte('\n')
	b.WriteString(timestamp)
	b.WriteByte('\n')
	b.WriteString(nonce)
	b.WriteByte('\n')
	b.WriteString(requestID)
	return []byte(b.String())
}

// NewNonce returns a 32-byte random hex nonce.
func NewNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("evidence: generate nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// RequestIDFor returns a deterministic request id for content-addressed
// retries. The id is stable across retries, so the collector can deduplicate
// them even when each retry uses a fresh nonce and timestamp.
func RequestIDFor(nodeID, method, path string, body []byte) string {
	sum := sha256.Sum256([]byte(requestDomain + "\x00" + nodeID + "\x00" +
		strings.ToUpper(method) + "\x00" + path + "\x00" + HashBytes(body)))
	return hex.EncodeToString(sum[:])
}

// SignHeaders produces the complete header set for one request. requestID may
// be empty, in which case a deterministic content id is used.
func SignHeaders(priv ed25519.PrivateKey, method, path string, body []byte, requestID string, now time.Time) (map[string]string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("evidence: signing key is %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	nodeID := EncodeKey(priv.Public().(ed25519.PublicKey))
	if requestID == "" {
		requestID = RequestIDFor(nodeID, method, path, body)
	}
	nonce, err := NewNonce()
	if err != nil {
		return nil, err
	}
	ts := FormatTime(now)
	sig := ed25519.Sign(priv, RequestMessage(method, path, body, ts, nonce, requestID))
	return map[string]string{
		HeaderNode:      nodeID,
		HeaderTimestamp: ts,
		HeaderNonce:     nonce,
		HeaderRequestID: requestID,
		HeaderSignature: hex.EncodeToString(sig),
	}, nil
}

// Node is one registered evidence submitter. NodeID is normally the hex
// Ed25519 public key; a deployment may use a stable alias, but then Pub is
// required. Roles are advisory labels ("client", "relay", "exit").
type Node struct {
	NodeID string   `json:"node_id"`
	Pub    string   `json:"pub"`
	Roles  []string `json:"roles,omitempty"`
}

// Registry is the trusted node identity set loaded by the collector.
type Registry struct {
	Nodes []Node `json:"nodes"`

	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

// LoadRegistry reads a registry JSON file and validates every entry.
func LoadRegistry(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("evidence: read registry %q: %w", path, err)
	}
	var r Registry
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("evidence: decode registry %q: %w", path, err)
	}
	if err := r.init(); err != nil {
		return nil, err
	}
	return &r, nil
}

// NewRegistry builds a registry from explicit entries.
func NewRegistry(nodes []Node) (*Registry, error) {
	r := &Registry{Nodes: append([]Node(nil), nodes...)}
	if err := r.init(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Registry) init() error {
	if len(r.Nodes) == 0 {
		return errors.New("evidence: registry has no nodes")
	}
	r.keys = make(map[string]ed25519.PublicKey, len(r.Nodes))
	for i, n := range r.Nodes {
		if n.NodeID == "" {
			return fmt.Errorf("evidence: registry node %d has no node_id", i)
		}
		keyHex := n.Pub
		if keyHex == "" {
			keyHex = n.NodeID
		}
		pub, err := DecodeKey(keyHex)
		if err != nil {
			return fmt.Errorf("evidence: registry node %q: %w", n.NodeID, err)
		}
		if prev, ok := r.keys[n.NodeID]; ok && !prev.Equal(pub) {
			return fmt.Errorf("evidence: registry node %q is listed with two keys", n.NodeID)
		}
		r.keys[n.NodeID] = pub
	}
	return nil
}

// Lookup returns the registered key for nodeID.
func (r *Registry) Lookup(nodeID string) (ed25519.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pub, ok := r.keys[nodeID]
	return pub, ok
}

// Roles returns the advisory roles for nodeID.
func (r *Registry) Roles(nodeID string) []string {
	for _, n := range r.Nodes {
		if n.NodeID == nodeID {
			return append([]string(nil), n.Roles...)
		}
	}
	return nil
}

// HasRole reports whether nodeID carries role.
func (r *Registry) HasRole(nodeID, role string) bool {
	for _, got := range r.Roles(nodeID) {
		if got == role {
			return true
		}
	}
	return false
}

// authInfo is one verified request identity.
type authInfo struct {
	NodeID    string
	Timestamp time.Time
	Nonce     string
	RequestID string
}

// AuthError is a rejected request. Status is the HTTP status the server should
// return.
type AuthError struct {
	Status int
	Reason string
}

func (e *AuthError) Error() string { return e.Reason }

func authError(status int, format string, a ...any) *AuthError {
	return &AuthError{Status: status, Reason: fmt.Sprintf(format, a...)}
}

// VerifyRequest checks the headers and signature for one request. It performs
// the node registration lookup first so an unregistered key never reaches the
// expensive Ed25519 verification path.
func VerifyRequest(r *Registry, method, path string, body []byte, hdr map[string]string, now time.Time, window time.Duration) (authInfo, error) {
	nodeID := strings.TrimSpace(hdr[HeaderNode])
	if nodeID == "" {
		return authInfo{}, authError(401, "missing %s", HeaderNode)
	}
	pub, ok := r.Lookup(nodeID)
	if !ok {
		return authInfo{}, authError(401, "node %q is not registered", nodeID)
	}
	timestamp := strings.TrimSpace(hdr[HeaderTimestamp])
	nonce := strings.TrimSpace(hdr[HeaderNonce])
	requestID := strings.TrimSpace(hdr[HeaderRequestID])
	sigHex := strings.TrimSpace(hdr[HeaderSignature])
	if timestamp == "" || nonce == "" || requestID == "" || sigHex == "" {
		return authInfo{}, authError(401, "missing request signature headers")
	}
	if len(requestID) > 128 || len(nonce) < 16 || len(nonce) > 256 {
		return authInfo{}, authError(400, "malformed request id/nonce")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return authInfo{}, authError(401, "malformed request signature")
	}
	ts, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return authInfo{}, authError(401, "malformed timestamp")
	}
	skew := now.Sub(ts)
	if skew < 0 {
		skew = -skew
	}
	if window > 0 && skew > window {
		return authInfo{}, authError(401, "timestamp outside the %s window", window)
	}
	if !ed25519.Verify(pub, RequestMessage(method, path, body, timestamp, nonce, requestID), sig) {
		return authInfo{}, authError(401, "request signature invalid")
	}
	return authInfo{NodeID: nodeID, Timestamp: ts, Nonce: nonce, RequestID: requestID}, nil
}

// nonceCache is a bounded, time-limited replay cache. Nonces are scoped by
// node id so two nodes cannot collide. It is intentionally in-memory: a replay
// window is short and the persisted RequestID index covers exact retries across
// restarts.
type nonceCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	max       int
	seen      map[string]time.Time
	lastPrune time.Time
}

func newNonceCache(ttl time.Duration, max int) *nonceCache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if max <= 0 {
		max = 200000
	}
	return &nonceCache{ttl: ttl, max: max, seen: make(map[string]time.Time)}
}

// accept records the nonce and reports false when it was already used.
func (c *nonceCache) accept(nodeID, nonce string, now time.Time) bool {
	key := nodeID + "\x00" + nonce
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	if _, ok := c.seen[key]; ok {
		return false
	}
	if len(c.seen) >= c.max {
		// Evict the oldest entries rather than letting memory grow without
		// bound. A replayed nonce whose entry was evicted still has to pass the
		// signature and timestamp checks.
		evict := c.max / 10
		if evict < 1 {
			evict = 1
		}
		type entry struct {
			k  string
			at time.Time
		}
		entries := make([]entry, 0, len(c.seen))
		for k, at := range c.seen {
			entries = append(entries, entry{k: k, at: at})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].at.Before(entries[j].at) })
		if evict > len(entries) {
			evict = len(entries)
		}
		for i := 0; i < evict; i++ {
			delete(c.seen, entries[i].k)
		}
	}
	c.seen[key] = now
	return true
}

func (c *nonceCache) pruneLocked(now time.Time) {
	if !c.lastPrune.IsZero() && now.Sub(c.lastPrune) < c.ttl/4 {
		return
	}
	c.lastPrune = now
	for k, at := range c.seen {
		if now.Sub(at) > c.ttl {
			delete(c.seen, k)
		}
	}
}
