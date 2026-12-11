package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dvpn-sim/internal/evidence"
)

// runServe runs the evidence collector as an internal module of the auditor.
// It is not a second audit service: the auditor binary owns the listener, the
// store, the registry and the same process identity used for audit reports.
func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auditor serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:19190", "evidence collector listen address")
	dataDir := fs.String("data", "", "evidence store directory (required)")
	nodesPath := fs.String("nodes", "", "registered node identity JSON (required)")
	window := fs.Duration("window", evidence.DefaultTimeWindow, "accepted request clock skew")
	nonceTTL := fs.Duration("nonce-ttl", evidence.DefaultNonceTTL, "replay-cache nonce lifetime")
	maxBody := fs.Int64("max-body", evidence.DefaultMaxBody, "maximum request body bytes")
	retention := fs.Duration("retention", 0, "delete stored evidence older than this on startup (0 = keep)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "auditor serve: "+format+"\n", a...)
		return 2
	}
	if *dataDir == "" {
		return usageErr("-data is required")
	}
	if *nodesPath == "" {
		return usageErr("-nodes is required")
	}
	registry, err := evidence.LoadRegistry(*nodesPath)
	if err != nil {
		fmt.Fprintf(stderr, "auditor serve: %v\n", err)
		return 1
	}
	store, err := evidence.OpenStore(*dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "auditor serve: %v\n", err)
		return 1
	}
	defer store.Close()
	if *retention > 0 {
		n, err := store.PruneBefore(time.Now().Add(-*retention))
		if err != nil {
			fmt.Fprintf(stderr, "auditor serve: retention prune: %v\n", err)
			return 1
		}
		if n > 0 {
			fmt.Fprintf(stdout, "auditor: evidence retention pruned %d record(s)\n", n)
		}
	}
	srv, err := evidence.NewServer(evidence.ServerConfig{
		Registry:   registry,
		Store:      store,
		TimeWindow: *window,
		NonceTTL:   *nonceTTL,
		MaxBody:    *maxBody,
	})
	if err != nil {
		fmt.Fprintf(stderr, "auditor serve: %v\n", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(stderr, "auditor serve: listen %s: %v\n", *listen, err)
		return 1
	}
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	addr := ln.Addr().String()
	fmt.Fprintf(stdout, "auditor: evidence collector listen=%s data=%s nodes=%d window=%s max_body=%d nonce_ttl=%s\n",
		addr, *dataDir, len(registry.Nodes), *window, *maxBody, *nonceTTL)
	fmt.Fprintf(stdout, "auditor: evidence endpoints POST %s %s %s %s GET %s{session}\n",
		evidence.PathReceipt, evidence.PathExitMeter, evidence.PathSessionEvent,
		evidence.PathManifest, evidence.PathSessionBase)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(stderr, "auditor serve: %v\n", err)
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			fmt.Fprintf(stderr, "auditor serve: shutdown: %v\n", err)
		}
	}
	return 0
}
