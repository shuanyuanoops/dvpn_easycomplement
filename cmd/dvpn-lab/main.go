package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"dvpn-sim/internal/lab/scenario"
	"dvpn-sim/internal/lab/supervisor"
)

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "dp-agent":
			runDPAgentCLI(os.Args[2:])
			return
		case "http-probe":
			runHTTPProbeCLI(os.Args[2:])
			return
		}
	}
	runSupervisorCLI(os.Args[1:])
}

func runDPAgentCLI(args []string) {
	fs := flag.NewFlagSet("dp-agent", flag.ExitOnError)
	sock := fs.String("control-sock", "", "Unix domain socket path for dp-agent control")
	runDir := fs.String("run-dir", "", "isolated run directory")
	fs.Parse(args)
	exe, _ := os.Executable()
	if err := scenario.RunDPAgent(*sock, *runDir, exe); err != nil {
		log.Fatalf("dp-agent: %v", err)
	}
}

func runHTTPProbeCLI(args []string) {
	fs := flag.NewFlagSet("http-probe", flag.ExitOnError)
	targetURL := fs.String("url", "", "HTTP/HTTPS URL to fetch directly without proxy")
	target := fs.String("target", "probe", "target service mode: probe|news|api|echo|inbox")
	caPath := fs.String("ca", "", "optional PEM CA file for end-to-end TLS 1.3 HTTPS target verification")
	timeout := fs.Duration("timeout", 12*time.Second, "HTTP request timeout")
	fs.Parse(args)
	if strings.TrimSpace(*targetURL) == "" {
		log.Fatal("http-probe: -url is required")
	}
	if err := scenario.RunHTTPProbeTargetWithCA(*targetURL, *target, *caPath, *timeout); err != nil {
		os.Exit(1)
	}
}

func runSupervisorCLI(args []string) {
	fs := flag.NewFlagSet("dvpn-lab", flag.ExitOnError)
	listenAddr := fs.String("listen", "127.0.0.1:17800", "loopback listen address for Web UI & Lab Supervisor (127.0.0.1 only)")
	repoRoot := fs.String("repo-root", "", "path to dvpn-sim repository root (defaults to cwd)")
	runRoot := fs.String("run-root", supervisor.DefaultRunRoot(), "parent directory for isolated dvpn-lab-<run-id> directories")
	profile := fs.String("profile", "", "optional profile to create & start immediately: component|evm-local|onion-local|scheme-a-local|scheme-a-evm-local")
	paddingMode := fs.String("padding-mode", "fixed", "onion cell padding mode: fixed|probabilistic")
	var transfer scenario.TransferConfig
	fs.StringVar(&transfer.Mode, "mode", "demo", "demo | stream | control")
	fs.BoolVar(&transfer.PayExitForward, "pay-exit-forward", false, "enable 6th blind-voucher grant for response-coupled Exit FORWARD billing")
	fs.BoolVar(&transfer.DoubleBuffer, "double-buffer", false, "prepare paid Grants before activation (stream only)")
	fs.StringVar(&transfer.ReverseCap, "reverse-cap", "", "stream reverse prediction limit: third (default) or half")
	fs.IntVar(&transfer.Vouchers, "stream-vouchers", 0, "stream one-shot vouchers (default 40)")
	fs.Uint64Var(&transfer.Denomination, "stream-denom", 0, "stream virtual credits per voucher (default 120000)")
	fs.Uint64Var(&transfer.Grant, "stream-grant", 0, "stream Grant bytes (default 33600)")
	fs.Uint64Var(&transfer.Window, "stream-window", 0, "stream unconfirmed limit (default 7200)")
	fs.IntVar(&transfer.Payload, "stream-bytes", 0, "stream net input bytes (default 65536)")
	fs.IntVar(&transfer.PaceMS, "stream-pace-ms", 0, "stream delay after 4096 B chunks in ms")
	grace := fs.Uint64("grace", 0, "settlement grace seconds")
	grantTTL := fs.Int("grant-ttl", 0, "default LinkGrant TTL in seconds for interactive Client UI")
	seedAlice := fs.Uint64("seed-alice", 0, "initial local test credits issued to Alice on Escrow profiles")
	autoBuy := fs.Int("auto-buy", 0, "optional number of blind vouchers to purchase automatically on startup")
	autoConnect := fs.Bool("auto-connect", false, "automatically establish 3-hop onion circuit on startup")
	measure := fs.Bool("measure", false, "short transfer with 20000 B grants (Scheme A run-once only)")
	runOnce := fs.Bool("run-once", false, "run selected -profile automated scenario once, write report.json, stop all processes, and exit")
	strictAuth := fs.Bool("strict-auth", false, "require explicit role token login on UI pages (no loopback demo cookie auto-issue)")
	cleanRun := fs.String("clean-run", "", "safely delete a marker-verified run directory by run ID and exit")
	cleanYes := fs.Bool("yes", false, "skip confirmation prompt for -clean-run")
	fs.Parse(args)

	if strings.TrimSpace(*cleanRun) != "" {
		verified, err := supervisor.VerifyRunMarker(*runRoot, *cleanRun)
		if err != nil {
			log.Fatalf("clean-run refused: %v", err)
		}
		fmt.Printf("Verified run directory to delete:\n  %s\n", verified)
		if !*cleanYes {
			fmt.Print("Confirm deletion? [y/N]: ")
			ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			ans = strings.TrimSpace(strings.ToLower(ans))
			if ans != "y" && ans != "yes" {
				fmt.Println("Aborted.")
				return
			}
		}
		if _, err := supervisor.CleanRunDir(*runRoot, *cleanRun); err != nil {
			log.Fatalf("clean-run failed: %v", err)
		}
		fmt.Printf("Removed verified run directory: %s\n", verified)
		return
	}

	root := strings.TrimSpace(*repoRoot)
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			log.Fatalf("getwd: %v", err)
		}
		root = wd
	}
	exe, _ := os.Executable()

	mgr, err := scenario.NewManager(scenario.ManagerConfig{
		RepoRoot:     root,
		RunRoot:      *runRoot,
		SelfBin:      exe,
		StrictAuth:   *strictAuth,
		DefaultGrace: 2 * time.Second,
	})
	if err != nil {
		log.Fatalf("init lab manager: %v", err)
	}
	defer mgr.Close()
	lifetime, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	if *measure && (transfer.Mode != "demo" || !*runOnce || (*profile != "" && *profile != scenario.ProfileSchemeAEVMLocal && *profile != scenario.ProfileSchemeALocal)) {
		log.Fatal("measure requires Scheme A --run-once")
	}
	if *runOnce {
		if *autoBuy != 0 || *autoConnect {
			log.Fatal("请将 --run-once 与交互演示参数分开运行")
		}
		prof := strings.TrimSpace(*profile)
		if prof == "" {
			prof = scenario.ProfileSchemeALocal
		}
		if err := scenario.PreflightCheck(prof); err != nil {
			log.Fatalf("preflight failed for profile %s: %v", prof, err)
		}
		manifest, err := mgr.CreateRun(prof, *paddingMode)
		if err != nil {
			log.Fatalf("create run: %v", err)
		}
		ctx, cancel := context.WithTimeout(lifetime, 4*time.Minute)
		defer cancel()
		fmt.Printf("== dvpn-lab --run-once: run_id=%s profile=%s padding=%s dir=%s ==\n",
			manifest.RunID, prof, *paddingMode, manifest.RunDir)
		if err := mgr.StartRun(ctx, manifest.RunID, scenario.StartOptions{
			Profile:     prof,
			PaddingMode: *paddingMode,
			SeedAlice:   *seedAlice,
			GrantTTLSec: *grantTTL,
			GraceSec:    *grace,
			Transfer:    transfer,
		}); err != nil {
			log.Fatalf("start profile %s failed: %v", prof, err)
		}
		name := "full"
		if *measure {
			name = "measure"
		}
		scenarioCtx, stopScenario := context.WithTimeout(lifetime, mgr.AcceptanceTimeout(4*time.Minute))
		defer stopScenario()
		rep, err := mgr.RunScenario(scenarioCtx, manifest.RunID, name)
		_ = mgr.StopRun(manifest.RunID)
		if err != nil {
			log.Fatalf("scenario failed: %v", err)
		}
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			log.Fatal("cannot encode audited report")
		}
		fmt.Println(string(raw))
		if rep.RunID != "" {
			fmt.Printf("Report preserved at: %s\n", filepath.Join(manifest.RunDir, "report.json"))
		}
		if !rep.Passed {
			os.Exit(1)
		}
		return
	}

	// Validate interactive auto-start profile BEFORE binding HTTP listener or
	// creating any run directory so missing TUN/Foundry prerequisites fail fast.
	autoProf := strings.TrimSpace(*profile)
	if autoProf != "" {
		if err := scenario.PreflightCheck(autoProf); err != nil {
			log.Fatalf("preflight failed for profile %s: %v", autoProf, err)
		}
	}

	// Listen strictly on 127.0.0.1; if default port is already busy, auto-pick a free port.
	ln, err := scenario.ListenLoopback(*listenAddr)
	if err != nil {
		if strings.HasPrefix(strings.TrimSpace(*listenAddr), "127.0.0.1:") {
			ln, err = scenario.ListenLoopback("127.0.0.1:0")
		}
		if err != nil {
			log.Fatalf("listen loopback failed: %v", err)
		}
	}
	actualAddr := ln.Addr().String()
	baseURL := "http://" + actualAddr
	mgr.SetUIAddr(actualAddr)

	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return lifetime },
		Handler:           scenario.NewServer(mgr),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("dvpn-lab http server error: %v", err)
		}
	}()

	// Optional immediate profile startup on launch.
	if autoProf != "" {
		manifest, err := mgr.CreateRun(autoProf, *paddingMode)
		if err != nil {
			log.Fatalf("create run (%s): %v", autoProf, err)
		}
		fmt.Printf("== Starting profile=%s padding=%s run_id=%s ==\n", autoProf, *paddingMode, manifest.RunID)
		ctx, cancel := context.WithTimeout(lifetime, 3*time.Minute)
		if err := mgr.StartRun(ctx, manifest.RunID, scenario.StartOptions{
			Profile:     autoProf,
			PaddingMode: *paddingMode,
			SeedAlice:   *seedAlice,
			GrantTTLSec: *grantTTL,
			GraceSec:    *grace,
			Transfer:    transfer,
			AutoBuy:     *autoBuy,
			AutoConnect: *autoConnect,
		}); err != nil {
			cancel()
			log.Fatalf("start profile %s failed: %v", autoProf, err)
		}
		cancel()
	}

	fmt.Println("")
	fmt.Println("========================================================================")
	fmt.Println("dVPN-sim Lab Supervisor & Dual-Role Web UI READY (Local Simulation ONLY)")
	fmt.Println("========================================================================")
	fmt.Printf("  Portal (入口汇总) : %s/\n", baseURL)
	fmt.Printf("  Lab Console      : %s/lab\n", baseURL)
	fmt.Printf("  Client UI        : %s/client\n", baseURL)
	fmt.Printf("  Dest / Bob Inbox : %s/dest\n", baseURL)
	for _, rid := range scenario.DefaultRelayIDs {
		fmt.Printf("  %-16s : %s/relay/%s\n", strings.ToUpper(rid[:1])+rid[1:]+" UI", baseURL, rid)
	}
	if rid := mgr.ActiveRunID(); rid != "" {
		fmt.Printf("  Active Run ID    : %s\n", rid)
		t := mgr.TransferSettings()
		if t.Mode == "stream" {
			fmt.Printf("  double_buffer=%t reverse_cap=%s\n", t.DoubleBuffer, t.ReverseCap)
		}
		if t.Mode == "stream" || t.Mode == "control" {
			fmt.Printf("  %s · budget=%d denomination=%d grant=%d B credit_limit=%d B TTL=%d s grace=%d s · automatic settlement\n",
				t.Mode, t.Budget, t.Denomination, t.Grant, t.Window, t.TTL, t.Grace)
		}
	}
	if *strictAuth {
		fmt.Println("  Auth Mode        : STRICT (tokens saved ONLY in <run-dir>/keys/ui-access.json mode 0600)")
	} else {
		fmt.Println("  Auth Mode        : Local Loopback Isolated Sessions (Path-scoped HttpOnly SameSite=Strict + CSRF)")
	}
	fmt.Println("  Press Ctrl+C to cleanly stop ONLY this run's child processes (reports preserved).")
	fmt.Println("========================================================================")

	<-lifetime.Done()
	fmt.Println("\nShutting down dvpn-lab cleanly...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = srv.Shutdown(ctx)
	cancel()
	mgr.Close()
	fmt.Println("Stopped cleanly. Run directory and report preserved.")
}
