package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Uploader is the best-effort node-side helper. It never blocks forwarding:
// Enqueue is non-blocking and drops on a full queue, the HTTP work happens in a
// background worker, and every retry reuses the same content-addressed request
// id so the collector can deduplicate it.
type Uploader struct {
	baseURL     string
	key         ed25519.PrivateKey
	nodeID      string
	client      *http.Client
	retries     int
	backoff     time.Duration
	logf        func(format string, a ...any)
	queue       chan uploadJob
	pending     sync.WaitGroup
	started     atomic.Bool
	queueMu     sync.Mutex
	queueClosed bool
	delivered   atomic.Uint64
	failed      atomic.Uint64
	dropped     atomic.Uint64
	duplicate   atomic.Uint64
	conflict    atomic.Uint64
}

type uploadJob struct {
	path      string
	body      []byte
	requestID string
	kind      EvidenceType
}

// UploadConfig configures the helper.
type UploadConfig struct {
	// BaseURL is the collector root, for example http://127.0.0.1:19190.
	BaseURL string
	// Key signs every request. Required.
	Key ed25519.PrivateKey
	// NodeID is the registered node id. Default: hex(public key).
	NodeID string
	// Timeout is one HTTP attempt timeout. Default 3s.
	Timeout time.Duration
	// Retries is the number of additional attempts. Default 2 (3 attempts).
	Retries int
	// Backoff is the first retry delay, doubled per attempt. Default 100ms.
	Backoff time.Duration
	// QueueSize bounds the async queue. Default 64.
	QueueSize int
	// Logf receives best-effort failure messages. Default no-op.
	Logf func(format string, a ...any)
}

// NewUploader validates cfg.
func NewUploader(cfg UploadConfig) (*Uploader, error) {
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("evidence: invalid collector URL %q", cfg.BaseURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("evidence: collector URL scheme %q is not http/https", u.Scheme)
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("evidence: uploader key is %d bytes", len(cfg.Key))
	}
	if cfg.NodeID == "" {
		cfg.NodeID = EncodeKey(cfg.Key.Public().(ed25519.PublicKey))
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}
	if cfg.Retries == 0 {
		cfg.Retries = 2
	}
	if cfg.Backoff <= 0 {
		cfg.Backoff = 100 * time.Millisecond
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 64
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Uploader{
		baseURL: strings.TrimRight(cfg.BaseURL, "/"),
		key:     cfg.Key,
		nodeID:  cfg.NodeID,
		client:  &http.Client{Timeout: cfg.Timeout},
		retries: cfg.Retries,
		backoff: cfg.Backoff,
		logf:    cfg.Logf,
		queue:   make(chan uploadJob, cfg.QueueSize),
	}, nil
}

// NodeID returns the submitting node id.
func (u *Uploader) NodeID() string { return u.nodeID }

// Start launches the background worker. Call once. The worker lifetime is the
// uploader, not ctx: Close the uploader to drain and stop it. Keeping the
// worker independent of a request context prevents a canceled watch loop from
// stranding queued jobs whose WaitGroup entries would make Wait deadlock.
func (u *Uploader) Start(ctx context.Context) {
	_ = ctx
	if u.started.Swap(true) {
		return
	}
	go func() {
		for job := range u.queue {
			u.run(job)
			u.pending.Done()
		}
	}()
}

// Close stops accepting new work, drains the queue and lets Wait return. It is
// safe to call more than once.
func (u *Uploader) Close() {
	u.queueMu.Lock()
	defer u.queueMu.Unlock()
	if u.queueClosed {
		return
	}
	u.queueClosed = true
	close(u.queue)
}

// Enqueue submits one evidence body without blocking. false means the bounded
// queue was full and the copy was dropped; forwarding is never delayed.
func (u *Uploader) Enqueue(kind EvidenceType, body []byte) bool {
	path, err := uploadPath(kind)
	if err != nil {
		u.failed.Add(1)
		u.logf("evidence: %v", err)
		return false
	}
	job := uploadJob{
		path:      path,
		body:      append([]byte(nil), body...),
		requestID: RequestIDFor(u.nodeID, http.MethodPost, path, body),
		kind:      kind,
	}
	u.queueMu.Lock()
	defer u.queueMu.Unlock()
	if u.queueClosed {
		u.dropped.Add(1)
		u.logf("evidence: uploader is closed, dropped one %s", kind)
		return false
	}
	u.pending.Add(1)
	select {
	case u.queue <- job:
		return true
	default:
		u.pending.Done()
		u.dropped.Add(1)
		u.logf("evidence: upload queue full, dropped one %s", kind)
		return false
	}
}

func uploadPath(kind EvidenceType) (string, error) {
	switch kind {
	case TypeBatchReceipt:
		return PathReceipt, nil
	case TypeSessionEvent:
		return PathSessionEvent, nil
	case TypeManifest:
		return PathManifest, nil
	default:
		return "", fmt.Errorf("evidence: cannot upload type %q", kind)
	}
}

// UploadNow sends one body synchronously with the configured retries.
func (u *Uploader) UploadNow(ctx context.Context, kind EvidenceType, body []byte) error {
	path, err := uploadPath(kind)
	if err != nil {
		return err
	}
	return u.run(uploadJob{
		path:      path,
		body:      body,
		requestID: RequestIDFor(u.nodeID, http.MethodPost, path, body),
		kind:      kind,
	})
}

// Wait blocks until every enqueued job has been attempted. It does not stop the
// worker; call after the last Enqueue.
func (u *Uploader) Wait() { u.pending.Wait() }

// Stats returns delivery counters.
type UploadStats struct {
	Delivered  uint64 `json:"delivered"`
	Duplicates uint64 `json:"duplicates"`
	Failed     uint64 `json:"failed"`
	Dropped    uint64 `json:"dropped"`
	Conflicts  uint64 `json:"conflicts"`
}

// Stats returns the current counters.
func (u *Uploader) Stats() UploadStats {
	return UploadStats{
		Delivered:  u.delivered.Load(),
		Duplicates: u.duplicate.Load(),
		Failed:     u.failed.Load(),
		Dropped:    u.dropped.Load(),
		Conflicts:  u.conflict.Load(),
	}
}

func (u *Uploader) run(job uploadJob) error {
	var last error
	attempts := u.retries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			delay := u.backoff << (attempt - 1)
			if delay > 2*time.Second {
				delay = 2 * time.Second
			}
			time.Sleep(delay)
		}
		err := u.post(job)
		if err == nil {
			return nil
		}
		last = err
		if !retryable(err) {
			break
		}
	}
	u.failed.Add(1)
	u.logf("evidence: upload %s failed: %v", job.kind, last)
	return last
}

type uploadError struct {
	status    int
	body      string
	retryable bool
}

func (e *uploadError) Error() string {
	return fmt.Sprintf("collector returned status %d: %s", e.status, e.body)
}

func retryable(err error) bool {
	if ue, ok := err.(*uploadError); ok {
		return ue.retryable
	}
	return true // transport errors are retryable
}

func (u *Uploader) post(job uploadJob) error {
	headers, err := SignHeaders(u.key, http.MethodPost, job.path, job.body, job.requestID, time.Now())
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, u.baseURL+job.path, bytes.NewReader(job.body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	switch {
	case resp.StatusCode == http.StatusOK:
		var r appendResponse
		if json.Unmarshal(body, &r) == nil && r.Duplicate {
			u.duplicate.Add(1)
		} else {
			u.delivered.Add(1)
		}
		return nil
	case resp.StatusCode == http.StatusConflict:
		u.conflict.Add(1)
		return &uploadError{status: resp.StatusCode, body: strings.TrimSpace(string(body)), retryable: false}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return &uploadError{status: resp.StatusCode, body: strings.TrimSpace(string(body)), retryable: true}
	default:
		return &uploadError{status: resp.StatusCode, body: strings.TrimSpace(string(body)), retryable: false}
	}
}

// Get issues a signed GET for a collector path (for example a session query).
func (u *Uploader) Get(ctx context.Context, path string) ([]byte, error) {
	signPath := path
	if parsed, err := url.Parse(path); err == nil && parsed.Path != "" {
		signPath = parsed.Path
	}
	headers, err := SignHeaders(u.key, http.MethodGet, signPath, nil, "", time.Now())
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if resp.StatusCode != http.StatusOK {
		return body, fmt.Errorf("collector returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}
