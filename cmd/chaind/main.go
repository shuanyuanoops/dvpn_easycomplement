// Command chaind serves the local simulated ledger described in docs/CHAIN.md.
//
// It is a single-process JSON ledger: no consensus, no peers, no block
// production. It exposes POST /register, POST /grant, POST /settle, GET /state and
// GET /health, and optionally persists every accepted write to a JSON file.
//
// -auditor-pub is mandatory: POST /settle always requires a signed PASS audit
// report anchored to the client grant and exit claim. The report is verified
// and discarded; only its hash is stored. Without a trust anchor chaind refuses
// to start rather than silently accepting client-signature-only settlements.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/chainstore"
	"dvpn-sim/internal/usage"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "HTTP listen address")
	statePath := flag.String("state", "", "JSON state file (empty = memory only)")
	auditorPubPath := flag.String("auditor-pub", "", "hex Ed25519 auditor public key file (required); POST /settle requires a signed PASS audit report")
	settlementGrace := flag.Duration("settlement-grace", usage.DefaultSettlementGrace, "how long after a grant's expiry a settlement for pre-expiry service is still accepted")
	flag.Parse()

	if *auditorPubPath == "" {
		log.Fatalf("chaind: -auditor-pub is required; settlement fails closed without a provisioned audit trust anchor")
	}
	pub, err := loadAuditorPub(*auditorPubPath)
	if err != nil {
		log.Fatalf("chaind: %v", err)
	}
	opts := chainstore.Options{AuditorPub: pub, SettlementGrace: *settlementGrace}
	store, err := chainstore.OpenWithOptions(*statePath, opts)
	if err != nil {
		log.Fatalf("chaind: %v", err)
	}
	snapshot := store.Snapshot()
	if *statePath == "" {
		log.Printf("chaind: memory-only simulated ledger (no -state)")
	} else {
		log.Printf("chaind: loaded state %s nodes=%d settlements=%d paid=%d treasury=%d",
			*statePath, len(snapshot.Nodes), len(snapshot.Settlements),
			snapshot.Paid, snapshot.Treasury)
	}
	log.Printf("chaind: settlement audit required (auditor_pub=%x)", opts.AuditorPub)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newMux(store),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("chaind: listening on %s (simulated ledger, not a consensus chain)", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("chaind: %v", err)
	}
}

// loadAuditorPub reads the audit trust anchor. The file contains the hex
// encoding of an Ed25519 public key (64 hex characters), the same format
// cmd/chainclient keygen writes next to its seed as "<out>.pub". A private key
// is deliberately not accepted here: chaind only needs to verify, and keeping
// the auditor signing key out of the chain process preserves independence.
func loadAuditorPub(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("auditor public key must be 32 bytes (hex)")
	}
	return ed25519.PublicKey(raw), nil
}
