// Command asnode is one assignment server for Scheme C's 2-of-3 threshold
// decryption. It loads the public DKG (for binding checks) and exactly one
// private DKG share file, and exposes only public decryption points and DLEQ
// proofs:
//
//	GET  /health   liveness + this AS index
//	GET  /pub      dkg hash, index, public key, Feldman commitments and this AS's public share
//	POST /partial  {submissions:[...]} -> {index,threshold,shares:[{index,parts,dleq}]}
//
// POST /partial is stateless: every request recomputes s_i*C1 for the supplied
// ciphertexts, attaches a Chaum-Pedersen DLEQ proof for each chunk, and never
// returns s_i. It accepts one submission, a bare array, or an envelope with a
// "submissions" array (up to threshold.MaxPartialRequestSubmissions per
// request).
//
// The share file is bound to the public DKG by dkg_hash; startup fails unless
// -dkg hashes to the value recorded in -share and the scalar is the Feldman
// share for that index.
//
// SECURITY: there is no authentication, authorization, TLS, rate limiting or
// request replay protection. This is a local testbed component; do not expose
// it to an untrusted network. A production AS would authenticate publishers and
// use mutually authenticated TLS.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const maxPartialBody = 4 << 20 // 4 MiB: bounded batch + optional shuffle inputs/proof

type server struct {
	suite          *edwards25519.SuiteEd25519
	share          *threshold.ASShare
	authToken      string
	requireShuffle bool
}

func main() {
	sharePath := flag.String("share", "", "one AS share file written by matrixlab dkg -shares-dir")
	dkgPath := flag.String("dkg", "", "public DKG file the share must be bound to (required)")
	listen := flag.String("listen", "127.0.0.1:17180", "HTTP listen address")
	authToken := flag.String("auth-token", "", "optional shared bearer token required on POST /partial")
	authTokenFile := flag.String("auth-token-file", "", "optional file containing shared bearer token required on POST /partial")
	requireShuffle := flag.Bool("require-shuffle", false, "require verified Neff shuffle proof on POST /partial whenever len(submissions) >= 2")
	flag.Parse()
	if *sharePath == "" {
		log.Fatal("asnode: -share required (exactly one AS share file)")
	}
	if *dkgPath == "" {
		log.Fatal("asnode: -dkg required (public DKG used to verify the share's dkg_hash and index)")
	}
	token := strings.TrimSpace(*authToken)
	if *authTokenFile != "" {
		b, err := os.ReadFile(*authTokenFile)
		if err != nil {
			log.Fatalf("asnode: read -auth-token-file: %v", err)
		}
		token = strings.TrimSpace(string(b))
	}
	share, err := loadBoundShare(*sharePath, *dkgPath)
	if err != nil {
		log.Fatalf("asnode: %v", err)
	}
	pubShare, err := share.PublicShare()
	if err != nil {
		log.Fatalf("asnode: public share: %v", err)
	}
	s := &server{
		suite:          threshold.NewSuite(),
		share:          share,
		authToken:      token,
		requireShuffle: *requireShuffle,
	}
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		_ = httpServer.Close()
	}()

	pubShareRaw, _ := pubShare.MarshalBinary()
	fmt.Printf("asnode index=%d threshold=%d dkg_hash=%s listen=%s public_share=%x\n",
		share.Index, share.Threshold, share.DKGHash, *listen, pubShareRaw)
	authDesc := "NO AUTHENTICATION (local testbed only)"
	if token != "" {
		authDesc = "bearer-token auth enabled"
	}
	fmt.Printf("asnode: share bound to %s; %s; require_shuffle=%v; private share stays in %s\n",
		*dkgPath, authDesc, *requireShuffle, *sharePath)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("asnode: %v", err)
	}
}

// loadBoundShare is the only startup path that loads the private share. It
// refuses to start unless the share file belongs to exactly this public DKG
// (canonical dkg_hash, node index, commitments and Feldman scalar).
func loadBoundShare(sharePath, dkgPath string) (*threshold.ASShare, error) {
	if sharePath == "" {
		return nil, errors.New("-share required")
	}
	if dkgPath == "" {
		return nil, errors.New("-dkg required")
	}
	return threshold.LoadASShareForDKG(sharePath, dkgPath, threshold.NewSuite())
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/pub", s.pub)
	mux.HandleFunc("/partial", s.partial)
	mux.HandleFunc("/sign", s.sign)
	mux.HandleFunc("/shuffle", s.shuffle)
	return mux
}

func (s *server) checkAuth(r *http.Request) bool {
	if s.authToken == "" {
		return true
	}
	got := ""
	if hdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(hdr, "Bearer ") {
		got = strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	}
	return len(got) == len(s.authToken) && subtle.ConstantTimeCompare([]byte(got), []byte(s.authToken)) == 1
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status    string `json:"status"`
		Index     uint32 `json:"index"`
		Threshold uint32 `json:"threshold"`
	}{Status: "ok", Index: s.share.Index, Threshold: s.share.Threshold})
}

func (s *server) pub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Public-only AS information: dkg binding, index, commitments, public key
	// and public share. No scalar and no share field.
	info, err := s.share.PublicInfo()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) partial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPartialBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	req, err := threshold.UnmarshalPartialRequest(s.suite, body)
	if err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.DKGHash != "" && !strings.EqualFold(req.DKGHash, s.share.DKGHash) {
		http.Error(w, "dkg_hash mismatch", http.StatusConflict)
		return
	}
	needShuffle := (s.requireShuffle && len(req.Submissions) >= 2) || len(req.ShuffleProof) > 0 || len(req.Inputs) > 0
	if needShuffle {
		if len(req.Submissions) < 2 {
			http.Error(w, "shuffle proof requires at least 2 submissions", http.StatusBadRequest)
			return
		}
		if len(req.Inputs) != len(req.Submissions) || len(req.ShuffleProof) == 0 {
			http.Error(w, "missing shuffle inputs or proof", http.StatusBadRequest)
			return
		}
		res := &threshold.ShuffleResult{
			Submissions: req.Submissions,
			Proof:       req.ShuffleProof,
		}
		if err := threshold.VerifyShuffle(s.suite, s.share.PublicKey, req.Inputs, res); err != nil {
			http.Error(w, "invalid shuffle proof: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	resp := &threshold.PartialResponse{
		Index:     s.share.Index,
		Threshold: s.share.Threshold,
		Shares:    make([]*threshold.SubmissionShare, 0, len(req.Submissions)),
	}
	for i, sub := range req.Submissions {
		share, err := threshold.PartialDecryptSubmission(s.suite, s.share.Share, sub)
		if err != nil {
			http.Error(w, fmt.Sprintf("submission %d: %v", i, err), http.StatusBadRequest)
			return
		}
		resp.Shares = append(resp.Shares, share)
	}
	if err := resp.Validate(len(req.Submissions)); err != nil {
		http.Error(w, "internal: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) sign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req threshold.CommitteeSignRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad sign request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.DKGHash == "" || !strings.EqualFold(req.DKGHash, s.share.DKGHash) {
		http.Error(w, "dkg_hash mismatch", http.StatusConflict)
		return
	}
	digest, err := req.DecodeDigest()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sig, err := threshold.SignCommitteeDigest(s.suite, s.share, req.Domain, digest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, &threshold.CommitteeSignResponse{
		DKGHash:   s.share.DKGHash,
		Domain:    req.Domain,
		Threshold: s.share.Threshold,
		Sig:       *sig,
	})
}

func (s *server) shuffle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPartialBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	var env struct {
		DKGHash     string            `json:"dkg_hash"`
		Submissions []json.RawMessage `json:"submissions"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		http.Error(w, "bad shuffle request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if env.DKGHash == "" || !strings.EqualFold(env.DKGHash, s.share.DKGHash) {
		http.Error(w, "dkg_hash mismatch", http.StatusConflict)
		return
	}
	if len(env.Submissions) < 2 || len(env.Submissions) > threshold.MaxPartialRequestSubmissions {
		http.Error(w, fmt.Sprintf("shuffle requires between 2 and %d submissions, got %d",
			threshold.MaxPartialRequestSubmissions, len(env.Submissions)), http.StatusBadRequest)
		return
	}
	subs := make([]*threshold.Submission, 0, len(env.Submissions))
	for i, raw := range env.Submissions {
		sub, err := threshold.UnmarshalSubmission(s.suite, raw)
		if err != nil {
			http.Error(w, fmt.Sprintf("submission %d: %v", i, err), http.StatusBadRequest)
			return
		}
		subs = append(subs, sub)
	}
	res, err := threshold.ShuffleSubmissions(s.suite, s.share.PublicKey, subs, nil)
	if err != nil {
		http.Error(w, "shuffle: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := threshold.VerifyShuffle(s.suite, s.share.PublicKey, subs, res); err != nil {
		http.Error(w, "shuffle self-verify: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, &threshold.ShuffleResponse{
		Index:       s.share.Index,
		DKGHash:     s.share.DKGHash,
		Submissions: res.Submissions,
		Proof:       res.Proof,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
