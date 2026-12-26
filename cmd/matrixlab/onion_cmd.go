package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dvpn-sim/internal/blindvoucher"
	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/frame"
	"dvpn-sim/internal/onioncircuit"
	"dvpn-sim/internal/onionmeter"
	"dvpn-sim/internal/padding"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/runtimeview"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/tun"
)

// onionRelayCmd runs a Stage P2/P3 multi-circuit onion relay.
// It loads ONLY its own priv-relay.json and public dkg.json; its per-circuit
// role (Entry/Middle/Exit) and next hop are strictly determined by the
// 2-of-3 AS-committee-signed HopTicket verified during each circuit's PFS
// handshake. When -tun is enabled, the Exit TUN device is opened on demand
// when this relay serves an exit (hop=2) circuit (or eagerly with -eager-tun).
func onionRelayCmd(args []string) {
	fs := flag.NewFlagSet("onion-relay", flag.ExitOnError)
	privPath := fs.String("priv", "", "relay private setup file priv-*.json (required)")
	dkgFile := fs.String("dkg", "", "public DKG file (required)")
	listen := fs.String("listen", "", "UDP listen address (default: IP from priv file)")
	useTUN := fs.Bool("tun", false, "enable exit TUN delivery when serving hop=2 exit circuits")
	labExit := fs.Bool("lab-exit-tun", false, "allow lab controller to release the idle exit TUN with SIGUSR2")
	eagerTUN := fs.Bool("eager-tun", false, "open exit TUN immediately at startup (when -tun is set)")
	tunName := fs.String("tun-name", "", "override exit TUN interface name")
	tunIP := fs.String("tun-ip", "", "override exit TUN CIDR (default from priv file)")
	mtu := fs.Int("mtu", 0, "override exit TUN MTU (default from priv file or 800)")
	padMode := fs.String("padding-mode", "fixed", "reverse cell padding mode: fixed|probabilistic")
	frameSize := fs.Int("frame", onioncircuit.DefaultCellSize, "fixed cell size (bytes)")
	idleTimeout := fs.Duration("idle-timeout", onioncircuit.DefaultCircuitIdleTimeout, "reap idle circuits after this duration (0 disables idle reaping; ticket expiry still enforced)")
	maxCircuits := fs.Int("max-circuits", onioncircuit.DefaultMaxCircuits, "maximum concurrent circuits accepted by this relay")
	replayLog := fs.String("replay-log", "", "optional file path to persist accepted HopTicket tokens across restarts")
	meterOn := fs.Bool("meter", false, "enable Stage P4 per-hop bilateral forwarding metering & credit window")
	dirPath := fs.String("directory", "", "committee-signed RelayDirectory JSON (required when -meter is enabled)")
	meterMax := fs.Uint64("meter-max-bytes", onionmeter.DefaultMaxBytes, "Layer-1 authoritative LinkGrant MaxBytes economic cap")
	meterPrice := fs.Uint64("meter-price", onionmeter.DefaultPricePerByte, "Layer-1 locked LinkGrant price per confirmed onion_cell_wire_byte")
	meterGrantTTL := fs.Duration("meter-grant-ttl", onionmeter.DefaultGrantTTL, "Layer-1 LinkGrant validity duration")
	doubleBuffer := fs.Bool("double-buffer", false, "enable staged Scheme A voucher control")
	reverseHalf := fs.Bool("reverse-half", false, "use a half-Grant reverse prediction limit")
	streamPolicy := fs.String("stream-policy", "", "Scheme A adaptive or static renewal with bounded quota wait")
	meterWindow := fs.Uint64("meter-window", 0, "optional static Layer-2 credit window override in bytes (0 = dynamic BDP window)")
	meterTargetBps := fs.Uint64("meter-target-bps", onionmeter.DefaultTargetRateBps, "Layer-2 BDP target throughput in bits/sec")
	meterMinWin := fs.Uint64("meter-min-window", onionmeter.DefaultMinWindowBytes, "Layer-2 dynamic credit window floor in bytes")
	meterMaxWin := fs.Uint64("meter-max-window", onionmeter.DefaultMaxWindowBytes, "Layer-2 dynamic credit window hard stop-loss ceiling in bytes")
	meterBPWait := fs.Duration("meter-backpressure", onionmeter.DefaultBackpressureWait, "Layer-2 max backpressure wait for async ACK before stop-loss cutoff")
	meterAckInt := fs.Uint64("meter-ack-interval", onionmeter.DefaultAckIntervalBytes, "Layer-3 receiver cumulative ack batch interval in bytes")
	receiptsOut := fs.String("receipts-out", "", "optional JSON path to save dual-signed LinkReceipts on shutdown")
	receiptWAL := fs.String("receipt-wal", "", "optional JSONL batch WAL path for durable dual-signed LinkReceipts (D-9.1)")
	grantsOut := fs.String("grants-out", "", "optional JSON path to save verified LinkGrants on shutdown")
	escrowURL := fs.String("escrow-url", "", "Scheme A escrowd base URL for anonymous blind-voucher redemption")
	escrowPubHex := fs.String("escrow-pub", "", "pinned Scheme A Escrow Ed25519 public key hex")
	escrowCA := fs.String("escrow-ca", "", "optional TLS CA certificate PEM path for HTTPS escrowd")
	requireEscrow := fs.Bool("require-escrow", false, "reject unbacked local Grants and require Escrow-backed Grants on all paid links")
	telemetryEndpoint := fs.String("telemetry-endpoint", "", "optional Lab Supervisor telemetry endpoint (unix:///path.sock or http://127.0.0.1:port)")
	telemetryRunID := fs.String("telemetry-run-id", "", "optional Lab run ID for structured telemetry")
	telemetryID := fs.String("telemetry-id", "", "optional telemetry sender ID (defaults to priv label)")
	telemetryInterval := fs.Duration("telemetry-interval", time.Second, "telemetry snapshot publish interval")
	fs.Parse(args)
	if (*doubleBuffer || *reverseHalf) && (*streamPolicy != "adaptive" || !*meterOn || !*requireEscrow ||
		*padMode != "fixed" || *frameSize != 1200) {
		log.Fatal("onion-relay: staged funding and reverse prediction options require metered adaptive Scheme A with fixed 1200 B cells")
	}

	if *privPath == "" || *dkgFile == "" {
		log.Fatal("onion-relay: -priv and -dkg are required")
	}
	p, err := setup.Load(*privPath)
	if err != nil {
		log.Fatalf("onion-relay: load priv: %v", err)
	}
	privBytes, err := loadPrivX25519(*privPath)
	if err != nil {
		log.Fatalf("onion-relay: %v", err)
	}
	pubDKG, err := threshold.LoadPublicDKG(*dkgFile, threshold.NewSuite())
	if err != nil {
		log.Fatalf("onion-relay: load public DKG: %v", err)
	}
	listenAddr := *listen
	if listenAddr == "" {
		listenAddr = p.IP
	}
	if listenAddr == "" {
		log.Fatal("onion-relay: -listen or priv IP is required")
	}
	mode, err := padding.ParseMode(*padMode)
	if err != nil {
		log.Fatalf("onion-relay: -padding-mode: %v", err)
	}
	padPolicy, err := padding.New(padding.Config{Mode: mode, FixedSize: *frameSize})
	if err != nil {
		log.Fatalf("onion-relay: padding policy: %v", err)
	}
	tName := p.TUN
	if *tunName != "" {
		tName = *tunName
	}
	if tName == "" {
		tName = "dvpn1"
	}
	tIP := p.TUNIP
	if *tunIP != "" {
		tIP = *tunIP
	}
	tMTU := p.MTU
	if *mtu > 0 {
		tMTU = *mtu
	}
	if tMTU <= 0 {
		tMTU = 800
	}

	var (
		tunMu      sync.Mutex
		tunDev     *tun.Native
		ipToCircMu sync.RWMutex
		ipToCirc   = make(map[[4]byte]onioncircuit.CircID)
		node       *onioncircuit.RelayNode
	)

	ensureTUN := func() (*tun.Native, error) {
		tunMu.Lock()
		defer tunMu.Unlock()
		if tunDev != nil {
			return tunDev, nil
		}
		if tIP == "" {
			return nil, fmt.Errorf("onion-relay %s: -tun enabled but no -tun-ip configured", p.Label)
		}
		openTUN := tun.Open
		if *labExit {
			openTUN = tun.OpenInterruptible
		}
		dev, err := openTUN(tName)
		if err != nil {
			return nil, err
		}
		if err := tun.Configure(dev.Name(), tIP, tMTU); err != nil {
			_ = dev.Close()
			return nil, err
		}
		tunDev = dev
		fmt.Printf("onion-relay %s: exit TUN %s ready ip=%s mtu=%d\n", p.Label, dev.Name(), tIP, tMTU)

		// Reverse loop: Exit TUN -> lookup client IPv4 -> SendReverse over onion circuit.
		go func() {
			buf := make([]byte, 65535)
			for {
				n, err := dev.Read(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if len(pkt) < 20 || pkt[0]>>4 != 4 {
					continue
				}
				var dst [4]byte
				copy(dst[:], pkt[16:20])
				ipToCircMu.RLock()
				cid, ok := ipToCirc[dst]
				ipToCircMu.RUnlock()
				if !ok {
					continue
				}
				cellSz := *frameSize
				if padPolicy.Mode() == padding.Probabilistic {
					minCell := onioncircuit.MinDataCellSize + len(pkt)
					innerReq := minCell - frame.AuthHeaderSize
					if innerReq < 0 {
						innerReq = 0
					}
					if chosen, cerr := padPolicy.Choose(innerReq); cerr == nil && chosen >= minCell {
						cellSz = chosen
					}
				}
				if err := node.SendReverse(cid, pkt, cellSz); err != nil {
					log.Printf("onion-relay %s: SendReverse: %v", p.Label, err)
				}
			}
		}()
		return tunDev, nil
	}

	onExit := func(cid onioncircuit.CircID, payload []byte) {
		if !*useTUN {
			return
		}
		if len(payload) >= 20 && payload[0]>>4 == 4 {
			var src [4]byte
			copy(src[:], payload[12:16])
			ipToCircMu.Lock()
			ipToCirc[src] = cid
			ipToCircMu.Unlock()
		}
		dev, err := ensureTUN()
		if err != nil {
			log.Printf("onion-relay %s: open exit TUN: %v", p.Label, err)
			return
		}
		if n, err := dev.Write(payload); err != nil || n != len(payload) {
			log.Printf("onion-relay %s: write exit TUN: %d/%d: %v", p.Label, n, len(payload), err)
		}
	}

	var guard *privroute.TicketReplayGuard
	if *replayLog != "" {
		guard, err = privroute.NewPersistentTicketReplayGuard(*replayLog, time.Now().UTC())
		if err != nil {
			log.Fatalf("onion-relay: replay guard %s: %v", *replayLog, err)
		}
	}
	node, err = onioncircuit.BindRelayNodeWithGuard(p.Label, listenAddr, privBytes, pubDKG, onExit, guard)
	if err != nil {
		log.Fatalf("onion-relay: %v", err)
	}
	defer node.Close()
	node.IdleTimeout = *idleTimeout
	node.MaxCircuits = *maxCircuits
	if *meterOn {
		if *dirPath == "" {
			log.Fatal("onion-relay: -directory is required when -meter is enabled")
		}
		dirRaw, err := os.ReadFile(*dirPath)
		if err != nil {
			log.Fatalf("onion-relay: read directory: %v", err)
		}
		var relayDir privroute.RelayDirectory
		if err := json.Unmarshal(dirRaw, &relayDir); err != nil {
			log.Fatalf("onion-relay: decode directory: %v", err)
		}
		if err := relayDir.Verify(threshold.NewSuite(), pubDKG, time.Now().UTC()); err != nil {
			log.Fatalf("onion-relay: verify directory: %v", err)
		}
		rcptPriv, err := loadPrivReceiptEd25519(*privPath)
		if err != nil {
			log.Fatalf("onion-relay: %v", err)
		}
		var escrowPub ed25519.PublicKey
		if strings.TrimSpace(*escrowPubHex) != "" {
			b, err := hex.DecodeString(strings.TrimSpace(*escrowPubHex))
			if err != nil || len(b) != ed25519.PublicKeySize {
				log.Fatalf("onion-relay: invalid -escrow-pub hex")
			}
			escrowPub = ed25519.PublicKey(b)
		}
		var redeemer escrow.GrantRedeemer
		if strings.TrimSpace(*escrowURL) != "" {
			ec, err := buildEscrowClient(*escrowURL, "", "", *escrowCA)
			if err != nil {
				log.Fatalf("onion-relay: escrow client: %v", err)
			}
			redeemer = ec
		}
		if *requireEscrow && (len(escrowPub) == 0 || redeemer == nil) {
			log.Fatal("onion-relay: -require-escrow requires both -escrow-url and -escrow-pub")
		}
		node.Meter = &onioncircuit.MeterConfig{
			ReceiptPriv:  rcptPriv,
			Directory:    &relayDir,
			StreamPolicy: *streamPolicy,
			DoubleBuffer: *doubleBuffer,
			ReverseHalf:  *reverseHalf,
			MaxBytes:     *meterMax,
			PricePerByte: *meterPrice,
			GrantTTL:     *meterGrantTTL,
			WindowBytes:  *meterWindow,
			CreditWindow: onionmeter.CreditWindowConfig{

				TargetRateBps:       *meterTargetBps,
				MinWindowBytes:      *meterMinWin,
				MaxWindowBytes:      *meterMaxWin,
				BackpressureTimeout: *meterBPWait,
			},
			AckIntervalBytes:    *meterAckInt,
			ReceiptWALPath:      strings.TrimSpace(*receiptWAL),
			RequireEscrowBacked: *requireEscrow,
			EscrowPub:           escrowPub,
			EscrowRedeemer:      redeemer,
		}
		if *grantsOut != "" {
			if existingGrants, gerr := onionmeter.LoadGrantsJSON(*grantsOut); gerr == nil && len(existingGrants) > 0 {
				node.LoadArchivedGrants(existingGrants)
			}
		}
		// Hydrate previously archived dual-signed receipts from the WAL on startup
		// so a relay restart never wipes receipts.json on SIGUSR1 or shutdown.
		node.InitReceiptWAL()
		if *labExit {
			node.LoadDirectory = func() (*privroute.RelayDirectory, error) {
				raw, err := os.ReadFile(*dirPath)
				if err != nil {
					return nil, err
				}
				var d privroute.RelayDirectory
				if err = json.Unmarshal(raw, &d); err != nil {
					return nil, err
				}
				return &d, d.Verify(threshold.NewSuite(), pubDKG, time.Now().UTC())
			}
		}
	}
	node.OnCircuitClosed = func(cid onioncircuit.CircID) {
		ipToCircMu.Lock()
		for ip, cur := range ipToCirc {
			if cur == cid {
				delete(ipToCirc, ip)
			}
		}
		ipToCircMu.Unlock()
	}

	node.Start()
	if *useTUN && *eagerTUN {
		if _, err := ensureTUN(); err != nil {
			log.Fatalf("onion-relay: eager TUN: %v", err)
		}
	}

	fmt.Printf("onion-relay %s listening on %s pub=%x padding=%s\n", p.Label, node.Addr(), node.RelayPub, padPolicy.Mode())

	senderID := strings.TrimSpace(*telemetryID)
	if senderID == "" {
		senderID = p.Label
	}
	var rcptPubHex string
	if rp, rerr := loadPrivReceiptEd25519(*privPath); rerr == nil {
		rcptPubHex = hex.EncodeToString(rp.Public().(ed25519.PublicKey))
	}
	pub, terr := runtimeview.NewTelemetryPublisher(*telemetryEndpoint, "", *telemetryRunID, senderID, "relay")
	if terr != nil {
		log.Fatalf("onion-relay: telemetry publisher: %v", terr)
	}
	var detailTracker telemetryDetailTracker
	var lastObsSeq atomic.Uint64
	buildRelaySnap := func(procState string, forceDetails bool) *runtimeview.RelaySnapshot {
		now := time.Now().UTC()
		grants := node.Grants()
		receipts := node.Receipts()
		det := detailTracker.Evaluate(grants, receipts, now, forceDetails)
		obsSeq := node.ObservedWireCount()
		var obsFrames []runtimeview.ObservedFrameSummary
		if forceDetails || obsSeq != lastObsSeq.Load() {
			lastObsSeq.Store(obsSeq)
			rawObs := node.ObservedFrames()
			if len(rawObs) > 0 {
				obsFrames = make([]runtimeview.ObservedFrameSummary, 0, len(rawObs))
				for _, f := range rawObs {
					obsFrames = append(obsFrames, runtimeview.ObservedFrameSummary{
						Seq:              f.Seq,
						Timestamp:        f.Timestamp,
						Direction:        f.Direction,
						HopRole:          f.HopRole,
						WireBytes:        f.WireBytes,
						InCircID:         f.InCircID,
						OutCircID:        f.OutCircID,
						InCipherHex:      f.InCipherHex,
						OutCipherHex:     f.OutCipherHex,
						ASCIIPreview:     f.ASCIIPreview,
						EntropyBits:      f.EntropyBits,
						ExitBoundary:     f.ExitBoundary,
						ExitEncrypted:    f.ExitEncrypted,
						ExitPlainPreview: runtimeview.SanitizeString(f.ExitPlainPreview),
					})
				}
			}
		}

		tunMu.Lock()
		exitActive := tunDev != nil
		exitName := ""
		if tunDev != nil {
			exitName = tunDev.Name()
		}
		tunMu.Unlock()
		return &runtimeview.RelaySnapshot{
			RunID:                *telemetryRunID,
			RelayID:              senderID,
			NodePubHex:           rcptPubHex,
			X25519PubHex:         hex.EncodeToString(node.RelayPub),
			ListenAddr:           node.Addr(),
			Source:               "onion-relay",
			UpdatedAt:            now,
			ProcessState:         procState,
			PaddingMode:          string(padPolicy.Mode()),
			ExitTUNActive:        exitActive,
			ExitTUNName:          exitName,
			RequireEscrow:        *requireEscrow,
			ObservedRoles:        node.ObservedRoles(),
			ByteUnit:             onionmeter.ByteUnitOnionCellWire,
			ActiveCircuits:       node.ActiveCircuits(),
			CircuitsCreated:      node.Stats.CircuitsCreated.Load(),
			CircuitsReaped:       node.Stats.CircuitsReaped.Load(),
			ForwardFrames:        node.Stats.FwdFrames.Load(),
			ForwardWireBytes:     node.Stats.FwdBytes.Load(),
			ReverseFrames:        node.Stats.RevFrames.Load(),
			ReverseWireBytes:     node.Stats.RevBytes.Load(),
			TicketsRejected:      node.Stats.TicketsRejected.Load(),
			DroppedAuth:          node.Stats.DroppedAuth.Load(),
			MeterDropped:         node.Stats.MeterDropped.Load(),
			GrantDropped:         node.Stats.GrantExhaustedDropped.Load(),
			QueueOverflowDropped: node.Stats.QueueOverflowDropped.Load(),
			ForwardQuotaWaits:    node.Stats.ForwardQuotaWaits.Load(), ReverseQuotaWaits: node.Stats.ReverseQuotaWaits.Load(),
			ForwardWaitUS: node.Stats.ForwardWaitUS.Load(), ReverseWaitUS: node.Stats.ReverseWaitUS.Load(),
			BackpressureSent:           node.Stats.BackpressureSent.Load(),
			BackpressureRecv:           node.Stats.BackpressureRecv.Load(),
			ReceiptsSigned:             node.Stats.ReceiptsSigned.Load(),
			GrantsRecorded:             node.Stats.GrantsRecorded.Load(),
			GrantCount:                 len(grants),
			ReceiptCount:               len(receipts),
			TotalConfirmedWireBytes:    det.Totals.ConfirmedWireBytes,
			TotalPendingEstimateAmount: det.Totals.PendingEstimateAmount,
			MetricsOnly:                !det.IncludeDetails,
			DetailsVersion:             det.Version,
			GrantsTruncated:            det.GrantsTruncated,
			ReceiptsTruncated:          det.ReceiptsTruncated,
			Grants:                     det.Grants,
			Receipts:                   det.Receipts,
			ObservedSeq:                obsSeq,
			ObservedFrames:             obsFrames,
		}
	}
	var saveMu sync.Mutex
	saveRelayArtifacts := func() {
		saveMu.Lock()
		defer saveMu.Unlock()
		node.FlushReceiptWAL()
		if *receiptsOut != "" {
			if err := onionmeter.SaveReceiptsJSON(*receiptsOut, node.Receipts()); err != nil {
				log.Printf("onion-relay %s: save receipts: %v", p.Label, err)
			}
		}
		if *grantsOut != "" {
			if err := onionmeter.SaveGrantsJSON(*grantsOut, node.Grants()); err != nil {
				log.Printf("onion-relay %s: save grants: %v", p.Label, err)
			}
		}
	}
	if pub != nil {
		_ = pub.SendRelay(runtimeview.EventProcessStateChanged, buildRelaySnap(runtimeview.ProcessRunning, true))
	}
	stopTelemetry := make(chan struct{})
	if pub != nil {
		iv := *telemetryInterval
		if iv < 250*time.Millisecond {
			iv = time.Second
		}
		go func() {
			ticker := time.NewTicker(iv)
			defer ticker.Stop()
			for {
				select {
				case <-stopTelemetry:
					return
				case <-ticker.C:
					_ = pub.SendRelay(runtimeview.EventRelayMetricsSnapshot, buildRelaySnap(runtimeview.ProcessRunning, false))
				}
			}
		}()
	}

	usrSig := make(chan os.Signal, 2)
	signal.Notify(usrSig, syscall.SIGUSR1)
	releaseExit := make(chan os.Signal, 1)
	if *labExit {
		signal.Notify(releaseExit, syscall.SIGUSR2)
		defer signal.Stop(releaseExit)
	}
	go func() {
		for {
			select {
			case <-stopTelemetry:
				return
			case <-releaseExit:
				// The lab shares one device/address across sequential circuits.
				// Keep relay receipt archives, replay protection and keys alive.
				tunMu.Lock()
				if tunDev != nil {
					_ = tunDev.Close()
					tunDev = nil
				}
				ipToCircMu.Lock()
				clear(ipToCirc)
				ipToCircMu.Unlock()
				tunMu.Unlock()
			case <-usrSig:
				saveRelayArtifacts()
				if pub != nil {
					_ = pub.SendRelay(runtimeview.EventRelayMetricsSnapshot, buildRelaySnap(runtimeview.ProcessRunning, true))
				}
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	close(stopTelemetry)
	signal.Stop(usrSig)
	if pub != nil {
		_ = pub.SendRelay(runtimeview.EventProcessStateChanged, buildRelaySnap(runtimeview.ProcessStopping, false))
	}
	fmt.Printf("onion-relay %s stats: circuits=%d active=%d reaped=%d fwd_frames=%d fwd_bytes=%d rev_frames=%d rev_bytes=%d tickets_rejected=%d dropped_auth=%d meter_dropped=%d grant_dropped=%d grants=%d receipts=%d\n",
		p.Label,
		node.Stats.CircuitsCreated.Load(),
		node.ActiveCircuits(),
		node.Stats.CircuitsReaped.Load(),
		node.Stats.FwdFrames.Load(),
		node.Stats.FwdBytes.Load(),
		node.Stats.RevFrames.Load(),
		node.Stats.RevBytes.Load(),
		node.Stats.TicketsRejected.Load(),
		node.Stats.DroppedAuth.Load(),
		node.Stats.MeterDropped.Load(),
		node.Stats.GrantExhaustedDropped.Load(),
		len(node.Grants()),
		len(node.Receipts()),
	)
	saveRelayArtifacts()
	if pub != nil {
		_ = pub.SendRelay(runtimeview.EventProcessStateChanged, buildRelaySnap(runtimeview.ProcessStopped, true))
	}
	tunMu.Lock()
	if tunDev != nil {
		_ = tunDev.Close()
	}
	tunMu.Unlock()
}

// onionClientCmd runs a Stage P2/P3 onion client:
//  1. Loads the decrypted, verified ClientRouteBundle from Stage P1 fetch-route.
//  2. Dials Entry directly (UDP) or through matrixgate (TLS 1.3 + ECH + leaf pin).
//  3. Performs 3-step telescoping PFS circuit setup using AS-signed Tickets 0/1/2.
//  4. Opens the client TUN device and forwards IPv4 packets through 3 independent
//     AEAD onion layers with constant or probabilistic cell padding.
func onionClientCmd(args []string) {
	fs := flag.NewFlagSet("onion-client", flag.ExitOnError)
	routePath := fs.String("route", "", "decrypted ClientRouteBundle JSON from fetch-route (required)")
	tunName := fs.String("tun", "dvpn0", "client TUN interface name")
	tunIP := fs.String("tun-ip", "10.99.0.2/24", "client TUN CIDR")
	mtu := fs.Int("mtu", 800, "client TUN MTU")
	tlsMode := fs.Bool("tls", false, "connect to entry through TLS 1.3 + ECH matrixgate")
	gateway := fs.String("gateway", "", "TLS gateway address (when -tls is set)")
	tlsName := fs.String("tls-name", "dvpn.local", "TLS server name / ECH public name")
	tlsInsecure := fs.Bool("tls-insecure", false, "skip TLS cert verification (ignored when -pin is set)")
	pinHex := fs.String("pin", "", "leaf certificate SHA-256 hex pin")
	echConfigPath := fs.String("ech-config", "", "ECHConfigList file for TLS ECH")
	padMode := fs.String("padding-mode", "fixed", "onion cell padding mode: fixed|probabilistic")
	tlsFramingFlag := fs.String("tls-framing", "auto", "TLS stream framing: auto|fixed|length")
	frameSize := fs.Int("frame", onioncircuit.DefaultCellSize, "fixed cell size (bytes)")
	meterOn := fs.Bool("meter", false, "enable Stage P4 Link-0 bilateral metering with ephemeral per-circuit Ed25519 key")
	meterMax := fs.Uint64("meter-max-bytes", onionmeter.DefaultMaxBytes, "Layer-1 authoritative LinkGrant MaxBytes economic cap")
	meterPrice := fs.Uint64("meter-price", onionmeter.DefaultPricePerByte, "Layer-1 locked LinkGrant price per confirmed onion_cell_wire_byte")
	meterGrantTTL := fs.Duration("meter-grant-ttl", onionmeter.DefaultGrantTTL, "Layer-1 LinkGrant validity duration")
	doubleBuffer := fs.Bool("double-buffer", false, "enable staged Scheme A voucher control")
	reverseHalf := fs.Bool("reverse-half", false, "use a half-Grant reverse prediction limit")
	streamPolicy := fs.String("stream-policy", "", "Scheme A adaptive or static renewal with bounded quota wait")
	meterWindow := fs.Uint64("meter-window", 0, "optional static Layer-2 credit window override in bytes (0 = dynamic BDP window)")
	meterTargetBps := fs.Uint64("meter-target-bps", onionmeter.DefaultTargetRateBps, "Layer-2 BDP target throughput in bits/sec")
	meterMinWin := fs.Uint64("meter-min-window", onionmeter.DefaultMinWindowBytes, "Layer-2 dynamic credit window floor in bytes")
	meterMaxWin := fs.Uint64("meter-max-window", onionmeter.DefaultMaxWindowBytes, "Layer-2 dynamic credit window hard stop-loss ceiling in bytes")
	meterBPWait := fs.Duration("meter-backpressure", onionmeter.DefaultBackpressureWait, "Layer-2 max backpressure wait for async ACK before stop-loss cutoff")
	meterAckInt := fs.Uint64("meter-ack-interval", onionmeter.DefaultAckIntervalBytes, "Layer-3 receiver cumulative ack batch interval in bytes")
	receiptsOut := fs.String("receipts-out", "", "optional JSON path to save client Link-0 dual-signed receipts on shutdown")
	receiptWAL := fs.String("receipt-wal", "", "optional JSONL batch WAL path for durable Link-0 receipts (D-9.1)")
	grantsOut := fs.String("grants-out", "", "optional JSON path to save client Link-0 LinkGrants on shutdown")
	vouchersPath := fs.String("vouchers", "", "Scheme A client blind-voucher wallet JSON (from buy-vouchers)")
	journalPath := fs.String("journal", "", "optional Scheme A write-ahead redemption journal JSON path (0600) for crash recovery")
	escrowPubHex := fs.String("escrow-pub", "", "optional pinned Scheme A Escrow Ed25519 public key hex (defaults to wallet escrow_pub)")
	requireEscrow := fs.Bool("require-escrow", false, "require Escrow-backed Grants funded via blind vouchers")
	streamOut := fs.String("stream-stats", "", "write aggregate stream statistics on shutdown")
	autoRenew := fs.Bool("auto-renew", true, "seamlessly auto-renew low/exhausted Grants mid-circuit using spare wallet vouchers")
	payExitForward := fs.Bool("pay-exit-forward", false, "fund a 6th blind-voucher Grant so Exit also earns fairly for response-coupled FORWARD traffic")
	fundedGrantsOut := fs.String("funded-grants-out", "", "optional JSON path to save ClientFundedGrants (+ redeemPriv) for post-expiry Escrow refunds")
	telemetryEndpoint := fs.String("telemetry-endpoint", "", "optional Lab Supervisor telemetry endpoint (unix:///path.sock or http://127.0.0.1:port)")
	telemetryRunID := fs.String("telemetry-run-id", "", "optional Lab run ID for structured telemetry")
	telemetryID := fs.String("telemetry-id", "client-alice", "optional telemetry sender ID")
	telemetryInterval := fs.Duration("telemetry-interval", time.Second, "telemetry snapshot publish interval")
	fs.Parse(args)
	if (*doubleBuffer || *reverseHalf) && (*streamPolicy != "adaptive" || !*meterOn || !*requireEscrow ||
		*padMode != "fixed" || *frameSize != 1200 || *meterMax < 1200 || *meterMax%1200 != 0 ||
		!*autoRenew || strings.TrimSpace(*vouchersPath) == "" || strings.TrimSpace(*journalPath) == "") {
		log.Fatal("onion-client: staged funding and reverse prediction options require metered adaptive Scheme A with wallet, journal, auto-renew and whole fixed 1200 B cells")
	}

	if *routePath == "" {
		log.Fatal("onion-client: -route is required")
	}
	raw, err := os.ReadFile(*routePath)
	if err != nil {
		log.Fatalf("onion-client: read route: %v", err)
	}
	var bundle privroute.ClientRouteBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		log.Fatalf("onion-client: decode route: %v", err)
	}
	if err := bundle.Validate(); err != nil {
		log.Fatalf("onion-client: invalid route bundle: %v", err)
	}
	mode, err := padding.ParseMode(*padMode)
	if err != nil {
		log.Fatalf("onion-client: -padding-mode: %v", err)
	}
	padPolicy, err := padding.New(padding.Config{Mode: mode, FixedSize: *frameSize})
	if err != nil {
		log.Fatalf("onion-client: padding policy: %v", err)
	}
	tlsFraming, err := parseFraming(*tlsFramingFlag, padPolicy.Mode())
	if err != nil {
		log.Fatalf("onion-client: %v", err)
	}
	if *tlsMode && tlsFraming == framingFixed && padPolicy.Mode() == padding.Probabilistic {
		log.Fatal("onion-client: -tls-framing fixed requires -padding-mode fixed")
	}

	var conn onioncircuit.FrameConn
	fixedCell := *frameSize
	if padPolicy.Mode() == padding.Probabilistic {
		fixedCell = 0
	}
	if *tlsMode {
		addr := *gateway
		if addr == "" {
			addr = bundle.Hops[0].Gateway
		}
		if addr == "" {
			log.Fatal("onion-client: -gateway is required with -tls")
		}
		var echCfg []byte
		if *echConfigPath != "" {
			echCfg, err = os.ReadFile(*echConfigPath)
			if err != nil {
				log.Fatalf("onion-client: read -ech-config: %v", err)
			}
		}
		if tlsFraming == framingLength {
			conn, err = dialTLSLengthFramed(addr, *tlsName, *tlsInsecure, *pinHex, padPolicy.MaxFrameSize(), echCfg)
			fixedCell = 0
		} else {
			conn, err = dialGateway(addr, *tlsName, *tlsInsecure, *pinHex, *frameSize, echCfg)
		}
		if err != nil {
			log.Fatalf("onion-client: dial gateway %s: %v", addr, err)
		}
	} else {
		ua, err := net.ResolveUDPAddr("udp", bundle.Hops[0].Addr)
		if err != nil {
			log.Fatalf("onion-client: resolve entry %s: %v", bundle.Hops[0].Addr, err)
		}
		uc, err := net.DialUDP("udp", nil, ua)
		if err != nil {
			log.Fatalf("onion-client: dial entry %s: %v", bundle.Hops[0].Addr, err)
		}
		conn = &onioncircuit.UDPFrameConn{Conn: uc}
	}

	var meterCfg *onioncircuit.MeterConfig
	var loadedWallet *blindvoucher.Wallet
	if *meterOn {
		var escrowPub ed25519.PublicKey
		if strings.TrimSpace(*escrowPubHex) != "" {
			b, err := hex.DecodeString(strings.TrimSpace(*escrowPubHex))
			if err != nil || len(b) != ed25519.PublicKeySize {
				log.Fatalf("onion-client: invalid -escrow-pub hex")
			}
			escrowPub = ed25519.PublicKey(b)
		}
		var vouchers []*blindvoucher.WalletEntry
		if strings.TrimSpace(*vouchersPath) != "" {
			walletLock, err := blindvoucher.LockWallet(*vouchersPath)
			if err != nil {
				log.Fatalf("onion-client: %v", err)
			}
			defer walletLock.Close()
			w, err := blindvoucher.LoadWalletJSON(*vouchersPath)
			if err != nil {
				log.Fatalf("onion-client: load vouchers %s: %v", *vouchersPath, err)
			}
			loadedWallet = w
			vouchers = w.Entries
			if len(escrowPub) == 0 && len(w.EscrowPub) == ed25519.PublicKeySize {
				escrowPub = ed25519.PublicKey(append([]byte(nil), w.EscrowPub...))
			}
		}
		meterCfg = &onioncircuit.MeterConfig{
			StreamPolicy: *streamPolicy,
			DoubleBuffer: *doubleBuffer,
			ReverseHalf:  *reverseHalf,
			MaxBytes:     *meterMax,
			PricePerByte: *meterPrice,
			GrantTTL:     *meterGrantTTL,
			WindowBytes:  *meterWindow,
			CreditWindow: onionmeter.CreditWindowConfig{
				TargetRateBps:       *meterTargetBps,
				MinWindowBytes:      *meterMinWin,
				MaxWindowBytes:      *meterMaxWin,
				BackpressureTimeout: *meterBPWait,
			},
			AckIntervalBytes:    *meterAckInt,
			ReceiptWALPath:      strings.TrimSpace(*receiptWAL),
			RequireEscrowBacked: *requireEscrow,
			EscrowPub:           escrowPub,
			Vouchers:            vouchers,
			AutoRenew:           *autoRenew,
			PayExitForward:      *payExitForward,
			JournalPath:         strings.TrimSpace(*journalPath),
			WalletPath:          strings.TrimSpace(*vouchersPath),
			WalletRef:           loadedWallet,
		}
	}
	transportName := "UDP"
	if *tlsMode {
		if *echConfigPath != "" {
			transportName = "TLS1.3_ECH"
		} else {
			transportName = "TLS1.3"
		}
	}
	clientID := strings.TrimSpace(*telemetryID)
	if clientID == "" {
		clientID = "client-alice"
	}
	pub, terr := runtimeview.NewTelemetryPublisher(*telemetryEndpoint, "", *telemetryRunID, clientID, "client")
	if terr != nil {
		log.Fatalf("onion-client: telemetry publisher: %v", terr)
	}
	hopSummaries := runtimeview.SummarizeRouteHops(&bundle)
	if pub != nil {
		_ = pub.SendClient(runtimeview.EventClientCircuitStateChanged, &runtimeview.ClientSnapshot{
			RunID:        *telemetryRunID,
			ClientID:     clientID,
			Source:       "onion-client",
			UpdatedAt:    time.Now().UTC(),
			ProcessState: runtimeview.ProcessStarting,
			CircuitState: runtimeview.CircuitConnecting,
			Epoch:        bundle.Epoch,
			HopCount:     len(hopSummaries),
			Hops:         hopSummaries,
			Transport:    transportName,
			PaddingMode:  string(padPolicy.Mode()),
			ByteUnit:     onionmeter.ByteUnitOnionCellWire,
		})
	}

	circ, err := onioncircuit.DialOnionCircuitWithMeter(conn, &bundle, fixedCell, padPolicy, meterCfg)
	if err != nil {
		_ = conn.Close()
		if pub != nil {
			_ = pub.SendClient(runtimeview.EventRuntimeError, &runtimeview.ClientSnapshot{
				RunID:        *telemetryRunID,
				ClientID:     clientID,
				Source:       "onion-client",
				UpdatedAt:    time.Now().UTC(),
				ProcessState: runtimeview.ProcessFailed,
				CircuitState: runtimeview.CircuitFailed,
				Epoch:        bundle.Epoch,
				HopCount:     len(hopSummaries),
				Hops:         hopSummaries,
				Transport:    transportName,
				PaddingMode:  string(padPolicy.Mode()),
				ByteUnit:     onionmeter.ByteUnitOnionCellWire,
				LastError:    err.Error(),
			})
		}
		log.Fatalf("onion-client: 3-hop PFS handshake failed: %v", err)
	}

	fmt.Printf("onion-client: 3-hop PFS circuit established epoch=%d circ=%x hops=[%s -> %s -> %s] padding=%s\n",
		bundle.Epoch, circ.CircID[:4], bundle.Hops[0].AS, bundle.Hops[1].AS, bundle.Hops[2].AS, padPolicy.Mode())

	// A blocking syscall on File.Fd races Close during shutdown. Pollable
	// reads let Close wake the reader and join both packet pumps.
	dev, err := tun.OpenInterruptible(*tunName)
	if err != nil {
		log.Fatalf("onion-client: open TUN %s: %v", *tunName, err)
	}
	if err := tun.Configure(dev.Name(), *tunIP, *mtu); err != nil {
		log.Fatalf("onion-client: configure TUN %s: %v", dev.Name(), err)
	}
	fmt.Printf("onion-client: TUN %s ready ip=%s mtu=%d\n", dev.Name(), *tunIP, *mtu)

	var circuitStateVal atomic.Value
	circuitStateVal.Store(runtimeview.CircuitEstablished)
	var lastErrMu sync.Mutex
	var lastErrStr string
	setLastErr := func(s string) {
		lastErrMu.Lock()
		lastErrStr = s
		lastErrMu.Unlock()
	}
	getLastErr := func() string {
		lastErrMu.Lock()
		defer lastErrMu.Unlock()
		return lastErrStr
	}

	var detailTracker telemetryDetailTracker
	buildClientSnap := func(procState string, forceDetails bool) *runtimeview.ClientSnapshot {
		now := time.Now().UTC()
		grants := circ.Grants()
		receipts := circ.Receipts()
		funded := circ.FundedGrants()
		det := detailTracker.Evaluate(grants, receipts, now, forceDetails)

		cstate, _ := circuitStateVal.Load().(string)
		lastErr := getLastErr()
		if lastErr == "" {
			lastErr = circ.LastRenewError()
		}
		return &runtimeview.ClientSnapshot{
			RunID:             *telemetryRunID,
			ClientID:          clientID,
			Source:            "onion-client",
			UpdatedAt:         now,
			ProcessState:      procState,
			CircuitState:      cstate,
			Epoch:             bundle.Epoch,
			CircID:            hex.EncodeToString(circ.CircID[:]),
			HopCount:          len(hopSummaries),
			Hops:              hopSummaries,
			Transport:         transportName,
			PaddingMode:       string(padPolicy.Mode()),
			TUNName:           dev.Name(),
			TUNIP:             *tunIP,
			ByteUnit:          onionmeter.ByteUnitOnionCellWire,
			ForwardFrames:     circ.FwdFrames.Load(),
			ForwardWireBytes:  circ.FwdBytes.Load(),
			ReverseFrames:     circ.RevFrames.Load(),
			ReverseWireBytes:  circ.RevBytes.Load(),
			GrantCount:        len(grants),
			ReceiptCount:      len(receipts),
			FundedGrantCount:  len(funded),
			MeterDropped:      circ.MeterDropped.Load(),
			GrantDropped:      circ.GrantExhaustedDropped.Load(),
			BackpressureRecv:  circ.BackpressureRecv.Load(),
			MetricsOnly:       !det.IncludeDetails,
			DetailsVersion:    det.Version,
			GrantsTruncated:   det.GrantsTruncated,
			ReceiptsTruncated: det.ReceiptsTruncated,
			Grants:            det.Grants,
			Receipts:          det.Receipts,
			LastError:         lastErr,
		}
	}
	var saveMu sync.Mutex
	saveClientArtifacts := func() {
		saveMu.Lock()
		defer saveMu.Unlock()
		if *receiptsOut != "" {
			if err := onionmeter.SaveReceiptsJSON(*receiptsOut, circ.Receipts()); err != nil {
				log.Printf("onion-client: save receipts: %v", err)
			}
		}
		if *grantsOut != "" {
			if err := onionmeter.SaveGrantsJSON(*grantsOut, circ.Grants()); err != nil {
				log.Printf("onion-client: save grants: %v", err)
			}
		}
		if *fundedGrantsOut != "" {
			if err := saveClientFundedGrantsJSON(*fundedGrantsOut, circ.FundedGrants()); err != nil {
				log.Printf("onion-client: save funded grants: %v", err)
			}
		}
		// fundLinkOrder owns wallet writes under fundMu, including renewals.
		// SIGUSR1 and shutdown must never serialize the mutable wallet.
	}

	if pub != nil {
		_ = pub.SendClient(runtimeview.EventClientCircuitStateChanged, buildClientSnap(runtimeview.ProcessRunning, true))
	}
	var workers sync.WaitGroup
	stopTelemetry := make(chan struct{})
	if pub != nil {
		iv := *telemetryInterval
		if iv < 250*time.Millisecond {
			iv = time.Second
		}
		workers.Go(func() {
			ticker := time.NewTicker(iv)
			defer ticker.Stop()
			for {
				select {
				case <-stopTelemetry:
					return
				case <-ticker.C:
					_ = pub.SendClient(runtimeview.EventClientMeterSnapshot, buildClientSnap(runtimeview.ProcessRunning, false))
				}
			}
		})
	}

	usrSig := make(chan os.Signal, 2)
	signal.Notify(usrSig, syscall.SIGUSR1)
	workers.Go(func() {
		for {
			select {
			case <-stopTelemetry:
				return
			case <-usrSig:
				circ.FlushReceipts()
				time.Sleep(80 * time.Millisecond)
				saveClientArtifacts()
				if pub != nil {
					_ = pub.SendClient(runtimeview.EventClientMeterSnapshot, buildClientSnap(runtimeview.ProcessRunning, true))
				}
			}
		}
	})

	var shuttingDown atomic.Bool
	// Reverse loop: onion circuit -> Client TUN.
	workers.Go(func() {
		for {
			pkt, err := circ.RecvPacket()
			if err != nil {
				if !shuttingDown.Load() {
					circuitStateVal.Store(runtimeview.CircuitDisconnected)
					setLastErr(formatClientRecvError(err))
					log.Printf("onion-client: RecvPacket: %v", err)
					if pub != nil {
						_ = pub.SendClient(runtimeview.EventClientCircuitStateChanged, buildClientSnap(runtimeview.ProcessRunning, true))
					}
				}
				return
			}
			if _, err := dev.Write(pkt); err != nil {
				return
			}
			if circ.LastRenewError() == "" && getLastErr() != "" {
				setLastErr("")
			}
		}
	})

	// Forward loop: Client TUN -> 3-layer onion circuit.
	workers.Go(func() {
		buf := make([]byte, 65535)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			if len(pkt) < 20 || pkt[0]>>4 != 4 {
				continue
			}
			if shuttingDown.Load() {
				return
			}
			if err := circ.SendPacket(pkt); err != nil {
				msg := formatClientRecvError(err)
				if errors.Is(err, onionmeter.ErrGrantExpired) {
					msg = "当前链路授权有效期已到期（超时已自动停止扣费）；请点击「断开连接」释放旧会话（未用完押金可在宽限期后领回），再重新建立三跳连接"
				} else if errors.Is(err, onionmeter.ErrGrantExhausted) {
					if re := circ.LastRenewError(); re != "" {
						msg = re
					} else {
						msg = fmt.Sprintf("当前链路授权流量额度已用尽（%v）；请先断开连接并补购盲券，或换更大单券授权额度重新连接", err)
					}
				}
				setLastErr(msg)
				log.Printf("onion-client: SendPacket: %v", err)
			} else if circ.LastRenewError() == "" && getLastErr() != "" {
				setLastErr("")
			}
		}
	})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	shuttingDown.Store(true)
	close(stopTelemetry)
	signal.Stop(usrSig)
	if pub != nil {
		_ = pub.SendClient(runtimeview.EventProcessStateChanged, buildClientSnap(runtimeview.ProcessStopping, false))
	}
	_ = circ.Close()
	_ = dev.Close()
	workers.Wait()
	if *streamOut != "" {
		b, err := json.Marshal(circ.StreamStats())
		if err == nil {
			err = os.WriteFile(*streamOut, b, 0600)
		}
		if err != nil {
			log.Print("onion-client: unable to save stream metrics")
		}
	}
	circuitStateVal.Store(runtimeview.CircuitDisconnected)
	fmt.Printf("onion-client stats: fwd_frames=%d fwd_bytes=%d rev_frames=%d rev_bytes=%d meter_dropped=%d grant_dropped=%d grants=%d receipts=%d\n",
		circ.FwdFrames.Load(), circ.FwdBytes.Load(), circ.RevFrames.Load(), circ.RevBytes.Load(),
		circ.MeterDropped.Load(), circ.GrantExhaustedDropped.Load(), len(circ.Grants()), len(circ.Receipts()))
	saveClientArtifacts()
	if pub != nil {
		_ = pub.SendClient(runtimeview.EventProcessStateChanged, buildClientSnap(runtimeview.ProcessStopped, true))
	}
}

func expandCSVGlobs(csv string) []string {
	var paths []string
	seen := make(map[string]bool)
	for _, pat := range strings.Split(csv, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		matches, err := filepath.Glob(pat)
		if err != nil || len(matches) == 0 {
			if !seen[pat] {
				seen[pat] = true
				paths = append(paths, pat)
			}
			continue
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				paths = append(paths, m)
			}
		}
	}
	sort.Strings(paths)
	return paths
}

// settleOnionCmd verifies and settles Stage A–C Grant-bound dual-signed
// cumulative LinkReceipts. Settlement price comes strictly from verified
// LinkGrants (never from a CLI override), with optional atomic file persistence
// for restart recovery and idempotent replay handling.
func settleOnionCmd(args []string) {
	fs := flag.NewFlagSet("settle-onion", flag.ExitOnError)
	grantsCSV := fs.String("grants", "", "comma-separated paths or globs of LinkGrant JSON files (required)")
	filesCSV := fs.String("receipts", "", "comma-separated paths or globs of LinkReceipt JSON files (required)")
	ledgerPath := fs.String("ledger", "", "optional persistent SettlementLedger state JSON path (reloaded & updated atomically)")
	issuerPubHex := fs.String("issuer-pub", "", "optional pinned Grant issuer Ed25519 public key hex")
	grace := fs.Duration("grace", onionmeter.DefaultSettlementGrace, "settlement grace duration after Grant expiry")
	out := fs.String("out", "", "optional output path for settlement ledger summary JSON")
	fs.Parse(args)

	if strings.TrimSpace(*grantsCSV) == "" {
		log.Fatal("settle-onion: -grants is required (settlement prices must come from verified LinkGrants)")
	}
	if strings.TrimSpace(*filesCSV) == "" {
		log.Fatal("settle-onion: -receipts is required")
	}
	var expectedIssuer ed25519.PublicKey
	if strings.TrimSpace(*issuerPubHex) != "" {
		b, err := hex.DecodeString(strings.TrimSpace(*issuerPubHex))
		if err != nil || len(b) != ed25519.PublicKeySize {
			log.Fatalf("settle-onion: invalid -issuer-pub hex (want 32-byte Ed25519 pub)")
		}
		expectedIssuer = ed25519.PublicKey(b)
	}

	ledger, err := onionmeter.OpenSettlementLedger(*ledgerPath)
	if err != nil {
		log.Fatalf("settle-onion: open ledger: %v", err)
	}
	now := time.Now().UTC()

	grantPaths := expandCSVGlobs(*grantsCSV)
	registeredGrants := 0
	for _, gp := range grantPaths {
		gs, err := onionmeter.LoadGrantsJSON(gp)
		if err != nil {
			log.Fatalf("settle-onion: load grants %s: %v", gp, err)
		}
		for _, g := range gs {
			if err := ledger.RegisterGrantWithGrace(g, expectedIssuer, now, *grace); err != nil {
				log.Fatalf("settle-onion: register grant %s (%s): %v", gp, g.GrantHash, err)
			}
			registeredGrants++
		}
	}

	receiptPaths := expandCSVGlobs(*filesCSV)
	settledNew := 0
	settledIdempotent := 0
	var runDeltaBytes, runDeltaAmount uint64
	for _, p := range receiptPaths {
		rcpts, err := onionmeter.LoadReceiptsJSON(p)
		if err != nil {
			log.Fatalf("settle-onion: load %s: %v", p, err)
		}
		for _, r := range rcpts {
			res, err := ledger.Settle(r, now, *grace)
			if err != nil {
				log.Fatalf("settle-onion: settle %s (%s): %v", p, r.LinkKey(), err)
			}
			if res.Idempotent {
				settledIdempotent++
			} else {
				settledNew++
				runDeltaBytes += res.DeltaBytes
				runDeltaAmount += res.DeltaAmount
			}
		}
	}
	sum := ledger.Summary()
	if *out != "" {
		if err := ledger.SaveSummary(*out); err != nil {
			log.Fatalf("settle-onion: save summary: %v", err)
		}
	}
	fmt.Printf("settle-onion: grants=%d receipts_new=%d receipts_idempotent=%d delta_bytes=%d delta_amount=%d links=%d senders=%d total_bytes=%d total_amount=%d scope=%q\n",
		registeredGrants, settledNew, settledIdempotent, runDeltaBytes, runDeltaAmount,
		len(sum.Links), len(sum.PayoutBySender), sum.TotalBytes, sum.TotalAmount, sum.Scope)
}

func loadPrivReceiptEd25519(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		ReceiptPriv []byte `json:"receipt_priv"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.ReceiptPriv) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid Ed25519 receipt seed in %s", path)
	}
	return ed25519.NewKeyFromSeed(doc.ReceiptPriv), nil
}

type telemetryDetailResult struct {
	IncludeDetails    bool
	Version           uint64
	Totals            runtimeview.ReceiptTotals
	Grants            []runtimeview.GrantSummary
	Receipts          []runtimeview.ReceiptSummary
	GrantsTruncated   bool
	ReceiptsTruncated bool
}

// telemetryDetailTracker manages collision-resistant detail versioning, Grant
// expiry transitions, and full untruncated Receipt totals for onion-relay and
// onion-client telemetry emitters.
type telemetryDetailTracker struct {
	mu         sync.Mutex
	lastDigest string
	version    uint64
	hasTotals  bool
	lastTotals runtimeview.ReceiptTotals
}

func (t *telemetryDetailTracker) Evaluate(
	grants []*onionmeter.LinkGrant,
	receipts []*onionmeter.LinkReceipt,
	now time.Time,
	forceDetails bool,
) telemetryDetailResult {
	digest := runtimeview.DetailsFingerprintAt(grants, receipts, now)

	t.mu.Lock()
	changed := digest != t.lastDigest
	if changed || !t.hasTotals {
		t.lastTotals = runtimeview.ComputeReceiptTotals(receipts, grants)
		t.hasTotals = true
	}
	if changed {
		t.version++
		t.lastDigest = digest
	}
	ver := t.version
	totals := t.lastTotals
	t.mu.Unlock()

	includeDetails := forceDetails || changed
	res := telemetryDetailResult{
		IncludeDetails: includeDetails,
		Version:        ver,
		Totals:         totals,
	}
	if includeDetails {
		res.Grants, res.GrantsTruncated = runtimeview.SummarizeGrantsLimited(grants, now, runtimeview.DefaultMaxSummaryItems)
		res.Receipts, res.ReceiptsTruncated = runtimeview.SummarizeReceiptsLimited(receipts, grants, runtimeview.DefaultMaxSummaryItems)
	}
	return res
}

// formatClientRecvError turns low-level transport teardown errors (especially
// raw io.EOF when matrixgate closes an idle or broken TLS connection) into a
// clear Chinese diagnostic for Client UI.
func formatClientRecvError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "入口加密连接已断开（网关空闲超时或入口节点/网关已关闭）；请点击「断开连接」释放旧会话后再重新连接"
	}
	if errors.Is(err, net.ErrClosed) {
		return "加密隧道连接已关闭；请点击「断开连接」清理当前会话后再重新连接"
	}
	s := err.Error()
	low := strings.ToLower(s)
	if strings.Contains(low, "broken pipe") || strings.Contains(low, "connection reset") {
		return "入口加密连接被对端重置（入口网关或首跳节点可能已重启）；请点击「断开连接」后再重新连接"
	}
	return s
}
