// Command chaind serves the local simulated ledger described in docs/CHAIN.md.
//
// It is a single-process JSON ledger: no consensus, no peers, no block
// production. It exposes POST /register, POST /settle, GET /state and
// GET /health, and optionally persists every accepted write to a JSON file.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dvpn-sim/internal/chainstore"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "HTTP listen address")
	statePath := flag.String("state", "", "JSON state file (empty = memory only)")
	flag.Parse()

	store, err := chainstore.Open(*statePath)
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
