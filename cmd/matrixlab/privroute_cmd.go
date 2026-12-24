package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/dhtnet"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

func readOptionalToken(inline, file string) (string, error) {
	tok := strings.TrimSpace(inline)
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		tok = strings.TrimSpace(string(b))
	}
	return tok, nil
}

func dhtPutTTL(key string, val []byte, bootstrap string, ttl time.Duration) error {
	n, err := dhtnet.New("127.0.0.1:0", nil)
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.Discover(bootstrap); err != nil {
		return err
	}
	return n.PutReliableWithTTL(key, val, 3, ttl)
}

// signDirectoryCmd builds and signs a per-epoch RelayDirectory using 2-of-3
// independent AS committee nodes over HTTP (/sign). RESTRICTED/SUSPENDED/SLASHED
// relays are filtered before signing.
func signDirectoryCmd(args []string) {
	fs := flag.NewFlagSet("sign-directory", flag.ExitOnError)
	dir := fs.String("dir", "/tmp/dvpn-p1", "directory containing desc-*.json relay descriptors")
	dkgFile := fs.String("dkg", "", "public DKG file (required; never a share file)")
	as0 := fs.String("as0", "http://127.0.0.1:17380", "first AS committee URL")
	as1 := fs.String("as1", "http://127.0.0.1:17381", "second AS committee URL")
	asToken := fs.String("as-token", "", "optional bearer token for AS endpoints")
	asTokenFile := fs.String("as-token-file", "", "optional file containing bearer token for AS endpoints")
	asTimeout := fs.Duration("as-timeout", 10*time.Second, "timeout per AS HTTP request")
	epoch := fs.Uint64("epoch", 1, "directory epoch number (>= 1)")
	ttl := fs.Duration("ttl", 1*time.Hour, "directory validity lifetime")
	statusFile := fs.String("status-file", "", "optional JSON map of relay pub/operator_id -> reputation status")
	dhtBootstrap := fs.String("dht", "", "optional DHT bootstrap address; publish dir:epoch:<N> and dir:latest")
	out := fs.String("out", "", "signed RelayDirectory JSON output path (required)")
	fs.Parse(args)

	if *dkgFile == "" || *out == "" {
		log.Fatal("sign-directory: -dkg and -out are required")
	}
	token, err := readOptionalToken(*asToken, *asTokenFile)
	if err != nil {
		log.Fatalf("sign-directory: %v", err)
	}
	suite := threshold.NewSuite()
	pubDKG, err := threshold.LoadPublicDKG(*dkgFile, suite)
	if err != nil {
		log.Fatalf("sign-directory: load public DKG: %v", err)
	}
	var statuses map[string]string
	if *statusFile != "" {
		statuses, err = loadStatusFile(*statusFile)
		if err != nil {
			log.Fatalf("sign-directory: %v", err)
		}
	}
	files, err := filepath.Glob(filepath.Join(*dir, "desc-*.json"))
	if err != nil {
		log.Fatalf("sign-directory: glob descriptors: %v", err)
	}
	sort.Strings(files)
	if len(files) == 0 {
		log.Fatalf("sign-directory: no desc-*.json files found in %s", *dir)
	}
	relays := make([]privroute.RelayDescriptor, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			log.Fatalf("sign-directory: read %s: %v", f, err)
		}
		var desc privroute.RelayDescriptor
		if err := json.Unmarshal(raw, &desc); err != nil {
			log.Fatalf("sign-directory: decode %s: %v", f, err)
		}
		relays = append(relays, desc)
	}

	client, err := privroute.NewHTTPCommitteeClient(pubDKG, []string{*as0, *as1}, token, &http.Client{Timeout: *asTimeout})
	if err != nil {
		log.Fatalf("sign-directory: %v", err)
	}
	signedDir, excluded, err := privroute.SignRelayDirectory(
		context.Background(), suite, pubDKG, *epoch, relays, statuses, time.Now().UTC(), *ttl, client,
	)
	if err != nil {
		log.Fatalf("sign-directory: %v", err)
	}
	raw, err := json.MarshalIndent(signedDir, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		log.Fatalf("sign-directory: write %s: %v", *out, err)
	}
	if *dhtBootstrap != "" {
		if err := dhtPutTTL(privroute.DHTDirectoryKey(signedDir.Epoch), raw, *dhtBootstrap, *ttl); err != nil {
			log.Fatalf("sign-directory: dht put epoch key: %v", err)
		}
		if err := dhtPutTTL(privroute.DHTLatestDirectoryKey, raw, *dhtBootstrap, *ttl); err != nil {
			log.Fatalf("sign-directory: dht put latest key: %v", err)
		}
	}
	fmt.Printf("sign-directory: epoch=%d admitted=%d excluded=%d expires_at=%d signers=%d out=%s\n",
		signedDir.Epoch, len(signedDir.Relays), len(excluded), signedDir.ExpiresAt, len(signedDir.Signature.Sigs), *out)
}

// assignPrivateCmd runs Stage P1 private AS-controlled path assignment:
//  1. Verifies the committee-signed RelayDirectory.
//  2. Fetches encrypted client submissions (subc:<token>), runs a cascaded
//     multi-AS Neff shuffle (/shuffle) and DLEQ-verified 2-of-3 partial
//     decryption (/partial) over HTTP.
//  3. Assigns constrained AS-diverse 3-hop paths, obtains 2-of-3 committee
//     signatures on independent unlinkable HopTickets (0,1,2), and seals each
//     client's bundle into an EncryptedRouteEnvelope under ClientPub.
//  4. Publishes ONLY encrypted envelopes under blinded route:<lookup_tag> keys
//     (NEVER publishes a plaintext matrix.json).
func assignPrivateCmd(args []string) {
	fs := flag.NewFlagSet("assign-private", flag.ExitOnError)
	dir := fs.String("dir", "/tmp/dvpn-p1", "directory containing token-c-*.hex files")
	dkgFile := fs.String("dkg", "", "public DKG file (required; never a share file)")
	directoryPath := fs.String("directory", "", "committee-signed RelayDirectory JSON (required)")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address (reads subc:<token>, writes route:<lookup_tag>)")
	as0 := fs.String("as0", "http://127.0.0.1:17380", "first AS committee URL")
	as1 := fs.String("as1", "http://127.0.0.1:17381", "second AS committee URL")
	asToken := fs.String("as-token", "", "optional bearer token for AS endpoints")
	asTokenFile := fs.String("as-token-file", "", "optional file containing bearer token for AS endpoints")
	asTimeout := fs.Duration("as-timeout", 15*time.Second, "timeout per AS HTTP request")
	minStake := fs.Uint64("min-stake", torpath.DefaultMinStake, "minimum relay stake")
	reuseCap := fs.Int("reuse-cap", torpath.DefaultReuseCap, "max rows per relay")
	requiredTier := fs.String("required-tier", "", "minimum advertised relay service tier")
	ticketTTL := fs.Duration("ticket-ttl", 30*time.Minute, "per-hop ticket validity lifetime")
	outDir := fs.String("out-dir", "", "optional directory to also write encrypted route-<lookup_tag>.json files")
	fs.Parse(args)

	if *dkgFile == "" || *directoryPath == "" {
		log.Fatal("assign-private: -dkg and -directory are required")
	}
	token, err := readOptionalToken(*asToken, *asTokenFile)
	if err != nil {
		log.Fatalf("assign-private: %v", err)
	}
	suite := threshold.NewSuite()
	pubDKG, err := threshold.LoadPublicDKG(*dkgFile, suite)
	if err != nil {
		log.Fatalf("assign-private: load public DKG: %v", err)
	}
	dirRaw, err := os.ReadFile(*directoryPath)
	if err != nil {
		log.Fatalf("assign-private: read directory: %v", err)
	}
	var relayDir privroute.RelayDirectory
	if err := json.Unmarshal(dirRaw, &relayDir); err != nil {
		log.Fatalf("assign-private: decode directory: %v", err)
	}
	now := time.Now().UTC()
	if err := relayDir.Verify(suite, pubDKG, now); err != nil {
		log.Fatalf("assign-private: verify directory: %v", err)
	}

	tokenFiles, err := filepath.Glob(filepath.Join(*dir, "token-c-*.hex"))
	if err != nil {
		log.Fatalf("assign-private: glob client tokens: %v", err)
	}
	sort.Strings(tokenFiles)
	if len(tokenFiles) == 0 {
		log.Fatalf("assign-private: no client token-c-*.hex files in %s", *dir)
	}
	subs := make([]*threshold.Submission, 0, len(tokenFiles))
	for _, f := range tokenFiles {
		tb, err := os.ReadFile(f)
		if err != nil {
			log.Fatalf("assign-private: read %s: %v", f, err)
		}
		tok := strings.TrimSpace(string(tb))
		raw, err := dhtGet("subc:"+tok, *dhtBootstrap)
		if err != nil {
			log.Fatalf("assign-private: dht get subc:%s: %v", tok, err)
		}
		sub, err := threshold.UnmarshalSubmission(suite, raw)
		if err != nil {
			log.Fatalf("assign-private: unmarshal submission %s: %v", tok, err)
		}
		subs = append(subs, sub)
	}

	client, err := privroute.NewHTTPCommitteeClient(pubDKG, []string{*as0, *as1}, token, &http.Client{Timeout: *asTimeout})
	if err != nil {
		log.Fatalf("assign-private: %v", err)
	}
	clientPubs, seed, steps, err := client.CascadedShuffleAndDecrypt(context.Background(), subs)
	if err != nil {
		log.Fatalf("assign-private: shuffle+decrypt: %v", err)
	}
	envelopes, report, err := privroute.AssignPrivateRoutes(
		context.Background(), suite, pubDKG, &relayDir, clientPubs, seed,
		torpath.SelectionConstraints{MinStake: *minStake, ReuseCap: *reuseCap, RequiredTier: *requiredTier},
		now, *ticketTTL, client,
	)
	if err != nil {
		log.Fatalf("assign-private: %v", err)
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			log.Fatalf("assign-private: mkdir %s: %v", *outDir, err)
		}
	}
	for _, env := range envelopes {
		raw, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		if *dhtBootstrap != "" {
			if err := dhtPutTTL(privroute.DHTRouteKey(env.LookupTag), raw, *dhtBootstrap, *ticketTTL); err != nil {
				log.Fatalf("assign-private: dht put route:%s: %v", env.LookupTag, err)
			}
		}
		if *outDir != "" {
			p := filepath.Join(*outDir, "route-"+env.LookupTag[:16]+".json")
			if err := os.WriteFile(p, raw, 0o644); err != nil {
				log.Fatalf("assign-private: write %s: %v", p, err)
			}
		}
	}
	fmt.Printf("assign-private: epoch=%d clients=%d eligible_relays=%d cascaded_shuffles=%d envelopes=%d (no plaintext matrix published)\n",
		relayDir.Epoch, len(clientPubs), report.Eligible, len(steps), len(envelopes))
}

// fetchRouteCmd fetches the client's EncryptedRouteEnvelope by its blinded
// lookup tag, decrypts it locally with the client's X25519 private key,
// verifies the signed RelayDirectory and all 3 committee-signed HopTickets,
// and writes the mode-0600 ClientRouteBundle.
func fetchRouteCmd(args []string) {
	fs := flag.NewFlagSet("fetch-route", flag.ExitOnError)
	privPath := fs.String("priv", "", "client private setup file priv-*.json (required)")
	dkgFile := fs.String("dkg", "", "public DKG file (required)")
	directoryPath := fs.String("directory", "", "optional local RelayDirectory JSON (if empty, fetched from DHT)")
	dhtBootstrap := fs.String("dht", "", "DHT bootstrap address")
	envelopesDir := fs.String("envelopes-dir", "", "optional local directory containing route-*.json envelopes (fallback if no DHT)")
	epoch := fs.Uint64("epoch", 0, "optional epoch number (0 = use directory epoch)")
	out := fs.String("out", "", "output path for decrypted ClientRouteBundle (mode 0600; required)")
	fs.Parse(args)

	if *privPath == "" || *dkgFile == "" || *out == "" {
		log.Fatal("fetch-route: -priv, -dkg, and -out are required")
	}
	p, err := setup.Load(*privPath)
	if err != nil {
		log.Fatalf("fetch-route: load priv: %v", err)
	}
	if p.Kind != "client" {
		log.Fatalf("fetch-route: %s is kind=%q, want client", *privPath, p.Kind)
	}
	privBytes, err := loadPrivX25519(*privPath)
	if err != nil {
		log.Fatalf("fetch-route: %v", err)
	}
	suite := threshold.NewSuite()
	pubDKG, err := threshold.LoadPublicDKG(*dkgFile, suite)
	if err != nil {
		log.Fatalf("fetch-route: load public DKG: %v", err)
	}
	now := time.Now().UTC()

	var dirRaw []byte
	if *directoryPath != "" {
		dirRaw, err = os.ReadFile(*directoryPath)
		if err != nil {
			log.Fatalf("fetch-route: read directory: %v", err)
		}
	} else if *dhtBootstrap != "" {
		key := privroute.DHTLatestDirectoryKey
		if *epoch > 0 {
			key = privroute.DHTDirectoryKey(*epoch)
		}
		dirRaw, err = dhtGet(key, *dhtBootstrap)
		if err != nil {
			log.Fatalf("fetch-route: dht get %s: %v", key, err)
		}
	} else {
		log.Fatal("fetch-route: -directory or -dht required")
	}
	var relayDir privroute.RelayDirectory
	if err := json.Unmarshal(dirRaw, &relayDir); err != nil {
		log.Fatalf("fetch-route: decode directory: %v", err)
	}
	if err := relayDir.Verify(suite, pubDKG, now); err != nil {
		log.Fatalf("fetch-route: verify directory: %v", err)
	}
	if *epoch > 0 && relayDir.Epoch != *epoch {
		log.Fatalf("fetch-route: directory epoch %d != requested %d", relayDir.Epoch, *epoch)
	}

	tag, err := privroute.LookupTag(relayDir.DKGHash, relayDir.Epoch, p.Pub())
	if err != nil {
		log.Fatalf("fetch-route: lookup tag: %v", err)
	}
	var envRaw []byte
	if *dhtBootstrap != "" {
		envRaw, err = dhtGet(privroute.DHTRouteKey(tag), *dhtBootstrap)
		if err != nil {
			log.Fatalf("fetch-route: dht get %s: %v", privroute.DHTRouteKey(tag), err)
		}
	} else if *envelopesDir != "" {
		envRaw, err = os.ReadFile(filepath.Join(*envelopesDir, "route-"+tag[:16]+".json"))
		if err != nil {
			log.Fatalf("fetch-route: read local envelope: %v", err)
		}
	} else {
		log.Fatal("fetch-route: -dht or -envelopes-dir required to fetch encrypted envelope")
	}
	var env privroute.EncryptedRouteEnvelope
	if err := json.Unmarshal(envRaw, &env); err != nil {
		log.Fatalf("fetch-route: decode envelope: %v", err)
	}
	bundle, err := privroute.OpenRoute(privBytes, &env, suite, pubDKG, &relayDir, now)
	if err != nil {
		log.Fatalf("fetch-route: open route: %v", err)
	}
	outRaw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, outRaw, 0o600); err != nil {
		log.Fatalf("fetch-route: write %s: %v", *out, err)
	}
	fmt.Printf("fetch-route: epoch=%d lookup_tag=%s hops=[%s(%s) -> %s(%s) -> %s(%s)] verified=true out=%s\n",
		bundle.Epoch, tag[:16],
		bundle.Hops[0].Addr, bundle.Hops[0].AS,
		bundle.Hops[1].Addr, bundle.Hops[1].AS,
		bundle.Hops[2].Addr, bundle.Hops[2].AS,
		*out)
}

// verifyTicketCmd verifies one per-hop committee-signed HopTicket on a relay.
func verifyTicketCmd(args []string) {
	fs := flag.NewFlagSet("verify-ticket", flag.ExitOnError)
	privPath := fs.String("priv", "", "relay private setup file priv-*.json (required)")
	dkgFile := fs.String("dkg", "", "public DKG file (required)")
	ticketPath := fs.String("ticket", "", "HopTicket JSON file (required)")
	fs.Parse(args)

	if *privPath == "" || *dkgFile == "" || *ticketPath == "" {
		log.Fatal("verify-ticket: -priv, -dkg, and -ticket are required")
	}
	p, err := setup.Load(*privPath)
	if err != nil {
		log.Fatalf("verify-ticket: load priv: %v", err)
	}
	suite := threshold.NewSuite()
	pubDKG, err := threshold.LoadPublicDKG(*dkgFile, suite)
	if err != nil {
		log.Fatalf("verify-ticket: load public DKG: %v", err)
	}
	raw, err := os.ReadFile(*ticketPath)
	if err != nil {
		log.Fatalf("verify-ticket: read ticket: %v", err)
	}
	var tk privroute.HopTicket
	if err := json.Unmarshal(raw, &tk); err != nil {
		log.Fatalf("verify-ticket: decode ticket: %v", err)
	}
	if err := tk.Verify(suite, pubDKG, p.Pub(), time.Now().UTC()); err != nil {
		log.Fatalf("verify-ticket: REJECT: %v", err)
	}
	fmt.Printf("verify-ticket: PASS relay=%s epoch=%d hop=%d next_addr=%q token=%x\n",
		p.Label, tk.Epoch, tk.Hop, tk.NextAddr, tk.Token[:8])
}

func loadPrivX25519(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Priv []byte `json:"priv"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Priv) != 32 {
		return nil, fmt.Errorf("invalid X25519 private key in %s", path)
	}
	return doc.Priv, nil
}
