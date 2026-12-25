// Command marketui launches a lightweight, cross-platform, loopback-only
// Bandwidth Market & Smart Routing console preview server (127.0.0.1:17801).
// It reuses internal/lab/marketui, internal/lab/auth (ScopeMarket),
// internal/lab/events, and web/market/* with zero Linux-only dependencies.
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
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/lab/auth"
	"dvpn-sim/internal/lab/events"
	"dvpn-sim/internal/lab/marketui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil); err != nil {
		fmt.Fprintf(os.Stderr, "marketui: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, onListen func(addr string)) error {
	fs := flag.NewFlagSet("marketui", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listenAddr := fs.String("listen", "127.0.0.1:17801", "loopback listen address (127.0.0.1 or localhost only)")
	strictAuth := fs.Bool("strict-auth", false, "require explicit POST /api/auth/login with ScopeMarket token")
	accessFile := fs.String("access-file", "", "optional path to write 0600 role access tokens JSON (for -strict-auth)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	ln, err := marketui.ListenLoopback(*listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	authMgr, err := auth.NewManager(nil, *strictAuth)
	if err != nil {
		return fmt.Errorf("init auth manager: %w", err)
	}
	if path := strings.TrimSpace(*accessFile); path != "" {
		if err := authMgr.WriteAccessFile0600(path); err != nil {
			return fmt.Errorf("write access file: %w", err)
		}
	}
	bus := events.NewBus(256)
	svc, err := marketui.NewDefaultService()
	if err != nil {
		return fmt.Errorf("init marketui service: %w", err)
	}

	srv := &http.Server{
		Handler:           marketui.NewStandaloneHandler(svc, authMgr, bus),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	bound := ln.Addr().String()
	// Print strictly loopback URL and mode summary — NEVER print any tokens or secrets.
	fmt.Fprintf(stdout, "dVPN-sim Market & Smart Routing Console listening on http://%s/market (strict-auth=%t)\n", bound, *strictAuth)
	if onListen != nil {
		onListen(bound)
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			_ = srv.Close()
		}
		return <-errCh
	case serveErr := <-errCh:
		return serveErr
	}
}
