// Command samplinglab generates synthetic client-side audit candidate sets for
// the randomized-audit demo. It is a lab tool, not part of the data plane: the
// real client produces the same JSON from observed TCP flows
// (cmd/matrixlab -audit-candidates-out).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/sampling"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("samplinglab", flag.ContinueOnError)
	n := fs.Int("n", 100, "number of synthetic flows")
	dropRatio := fs.Float64("drop-ratio", 0, "fraction of flows classified NO_RESPONSE (0..1)")
	tier := fs.String("tier", "basic", "service tier written into the commitment")
	session := fs.String("session", "sampling-demo", "session id")
	epoch := fs.Int64("epoch", 1, "audit epoch")
	outDir := fs.String("out-dir", "", "output directory (required)")
	keyPath := fs.String("client-key", "", "client Ed25519 private key file (hex); empty = generate")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *outDir == "" {
		fmt.Fprintln(os.Stderr, "samplinglab: -out-dir is required")
		return 2
	}
	if *n <= 0 {
		fmt.Fprintln(os.Stderr, "samplinglab: -n must be positive")
		return 2
	}
	if *dropRatio < 0 || *dropRatio > 1 {
		fmt.Fprintln(os.Stderr, "samplinglab: -drop-ratio must be in [0,1]")
		return 2
	}
	if *epoch <= 0 {
		fmt.Fprintln(os.Stderr, "samplinglab: -epoch must be positive")
		return 2
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: %v\n", err)
		return 1
	}

	var priv ed25519.PrivateKey
	if *keyPath != "" {
		b, err := os.ReadFile(*keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "samplinglab: read client key: %v\n", err)
			return 1
		}
		raw, err := hex.DecodeString(string(b))
		if err != nil {
			fmt.Fprintf(os.Stderr, "samplinglab: client key is not hex: %v\n", err)
			return 1
		}
		switch len(raw) {
		case ed25519.SeedSize:
			priv = ed25519.NewKeyFromSeed(raw)
		case ed25519.PrivateKeySize:
			priv = ed25519.PrivateKey(raw)
		default:
			fmt.Fprintf(os.Stderr, "samplinglab: client key is %d bytes\n", len(raw))
			return 1
		}
	} else {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "samplinglab: generate key: %v\n", err)
			return 1
		}
		priv = generated
		if err := os.WriteFile(filepath.Join(*outDir, "client.key"), []byte(hex.EncodeToString(priv)), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "samplinglab: write client key: %v\n", err)
			return 1
		}
	}
	pub := priv.Public().(ed25519.PublicKey)
	if err := os.WriteFile(filepath.Join(*outDir, "client.pub"), []byte(hex.EncodeToString(pub)), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: write client pub: %v\n", err)
		return 1
	}

	start := time.Now().Add(-time.Minute).UnixNano()
	candidates := make([]sampling.Candidate, 0, *n)
	dropEvery := 0
	if *dropRatio > 0 {
		dropEvery = int(1 / *dropRatio)
	}
	for i := 0; i < *n; i++ {
		result := sampling.SuccessObserved
		if dropEvery > 0 && (i+1)%dropEvery == 0 {
			result = sampling.NoResponse
		}
		response := uint64(1200)
		if result != sampling.SuccessObserved {
			response = 0
		}
		candidates = append(candidates, sampling.Candidate{
			Version:       sampling.Version,
			Session:       *session,
			FlowID:        fmt.Sprintf("flow-%04d", i),
			ExitID:        "exit-demo",
			ClientID:      "client-demo",
			Direction:     sampling.DirectionForward,
			Epoch:         *epoch,
			Protocol:      sampling.TCP,
			StartUnixNano: start + int64(i)*int64(time.Millisecond),
			EndUnixNano:   start + int64(i+1)*int64(time.Millisecond),
			RequestBytes:  100,
			ResponseBytes: response,
			Result:        result,
		})
	}
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: build tree: %v\n", err)
		return 1
	}
	commitment := sampling.Commitment{
		Version:   sampling.Version,
		Session:   *session,
		Epoch:     *epoch,
		Tier:      *tier,
		Count:     len(candidates),
		Root:      tree.Root,
		CreatedAt: time.Now().Unix(),
	}
	if err := commitment.Sign(priv); err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: sign commitment: %v\n", err)
		return 1
	}
	if err := writeJSON(filepath.Join(*outDir, "candidates.json"), candidates); err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: %v\n", err)
		return 1
	}
	if err := writeJSON(filepath.Join(*outDir, "commitment.json"), commitment); err != nil {
		fmt.Fprintf(os.Stderr, "samplinglab: %v\n", err)
		return 1
	}
	stats := sampling.Summarize(candidates)
	fmt.Printf("samplinglab: dir=%s n=%d drop_ratio=%.2f tier=%s root=%s success=%d no_response=%d failure_rate=%.4f pub=%s\n",
		*outDir, len(candidates), *dropRatio, *tier, tree.Root,
		stats.Success, stats.NoResponse, stats.FailureRate, hex.EncodeToString(pub))
	return 0
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}
