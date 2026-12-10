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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4/group/edwards25519"
)

const maxPartialBody = 1 << 20 // 1 MiB: plenty for one bounded batch

type server struct {
	suite *edwards25519.SuiteEd25519
	share *threshold.ASShare
}

func main() {
	sharePath := flag.String("share", "", "one AS share file written by matrixlab dkg -shares-dir")
	dkgPath := flag.String("dkg", "", "public DKG file the share must be bound to (required)")
	listen := flag.String("listen", "127.0.0.1:17180", "HTTP listen address")
	flag.Parse()
	if *sharePath == "" {
		log.Fatal("asnode: -share required (exactly one AS share file)")
	}
	if *dkgPath == "" {
		log.Fatal("asnode: -dkg required (public DKG used to verify the share's dkg_hash and index)")
	}
	share, err := loadBoundShare(*sharePath, *dkgPath)
	if err != nil {
		log.Fatalf("asnode: %v", err)
	}
	pubShare, err := share.PublicShare()
	if err != nil {
		log.Fatalf("asnode: public share: %v", err)
	}
	s := &server{suite: threshold.NewSuite(), share: share}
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
	fmt.Printf("asnode: share bound to %s; NO AUTHENTICATION (local testbed only); private share stays in %s\n",
		*dkgPath, *sharePath)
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
	return mux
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
