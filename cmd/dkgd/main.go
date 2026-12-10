// Command dkgd is one independent assignment server for a real, multi-process
// Pedersen DKG (Scheme C, 3 AS nodes, threshold 2).
//
// Each dkgd process has its own long-term Ed25519 identity key and never sees
// another AS's private share. A coordinator (cmd/dkgctl) moves only signed
// protocol messages between processes:
//
//	GET  /health                              liveness, index, identity public key
//	POST /dkg/start                           accept a session manifest, generate local deals
//	GET  /dkg/{session}/status                public phase/count status
//	GET  /dkg/{session}/outbox/{kind}         this AS's signed envelope for ?recipient=N
//	POST /dkg/{session}/deals                 accept a signed deal envelope
//	POST /dkg/{session}/responses             accept a signed response envelope
//	POST /dkg/{session}/justifications        accept a signed justification envelope
//	POST /dkg/{session}/phase/respond         process received deals, produce response/complaints
//	POST /dkg/{session}/phase/justify         process responses, produce justifications if needed
//	POST /dkg/{session}/finalize              compute + persist exactly this AS's share (0600)
//	GET  /dkg/{session}/result                public transcript (threshold/commits/public key/nodes)
//	GET  /dkg/{session}/verify                boolean check that the private share matches the commitments
//
// Every deal/response/justification envelope is Ed25519-signed by the sender
// and bound to the session id, configuration hash, sender index and recipient
// index. Replays, wrong-session messages and wrong-recipient messages are
// rejected. The kyber bundles carry their own session id and schnorr
// signatures, which are checked as well.
//
// SECURITY: this is a local testbed. There is no TLS/mTLS, no authorization of
// who may start a session beyond the manifest identity binding, and no rate
// limiting. Do not expose it to an untrusted network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	index := flag.Int("index", -1, "AS index in the session manifest (required, e.g. 0,1,2)")
	idPath := flag.String("id", "", "Ed25519 identity file (default: <data>/identity.json, created 0600 if absent)")
	listen := flag.String("listen", "127.0.0.1:17301", "HTTP listen address")
	dataDir := flag.String("data", "", "directory for this AS's private share and public transcript (default: /tmp/dvpn-dkg/as<index>)")
	flag.Parse()
	if *index < 0 {
		log.Fatal("dkgd: -index is required (0..n-1)")
	}
	if uint64(*index) > uint64(^uint32(0)) {
		log.Fatal("dkgd: -index out of range")
	}
	dir := *dataDir
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "dvpn-dkg", fmt.Sprintf("as%d", *index))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("dkgd: data dir: %v", err)
	}
	identityPath := *idPath
	if identityPath == "" {
		identityPath = filepath.Join(dir, "identity.json")
	}
	pub, priv, err := loadOrCreateIdentity(identityPath)
	if err != nil {
		log.Fatalf("dkgd: identity: %v", err)
	}
	srv := newDKGServer(uint32(*index), pub, priv, dir)
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           srv.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	fmt.Printf("dkgd index=%d identity=%x listen=%s data=%s\n", *index, []byte(pub), *listen, dir)
	fmt.Printf("dkgd: local testbed; signed envelopes, no TLS/mTLS; private shares stay in %s\n", dir)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("dkgd: %v", err)
	}
}
