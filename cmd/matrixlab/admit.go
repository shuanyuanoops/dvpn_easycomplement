package main

// `matrixlab admit` is a policy checker for the client-side admission gate. It
// does not join the network or open a transport: it answers whether an honest
// client would start a new session through an exit with the given reputation
// status and advertised service tier.

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"dvpn-sim/internal/matrix"
)

func admitCmd(args []string) {
	fs := flag.NewFlagSet("admit", flag.ExitOnError)
	exitID := fs.String("exit-id", "", "exit operator id (or per-epoch node id) to check")
	exitTier := fs.String("exit-tier", "basic", "exit advertised service tier")
	requiredTier := fs.String("required-tier", "", "minimum tier required by the client")
	statusFile := fs.String("status-file", "", "JSON map of node/operator id -> reputation status")
	fs.Parse(args)
	if *exitID == "" {
		fmt.Fprintln(os.Stderr, "admit: -exit-id is required")
		os.Exit(2)
	}
	status, err := loadAdmissionStatus(*statusFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "admit: %v\n", err)
		os.Exit(2)
	}
	c := matrix.ClientFile{
		ExitPub:        make([]byte, 32),
		ExitOperatorID: *exitID,
		ExitTier:       *exitTier,
	}
	if err := checkExitAdmission(c, *requiredTier, status); err != nil {
		fmt.Printf("admit: DENY exit=%s status=%s tier=%s required_tier=%s reason=%q\n",
			*exitID, statusLabel(status, *exitID), *exitTier, *requiredTier, err.Error())
		os.Exit(3)
	}
	fmt.Printf("admit: ALLOW exit=%s status=%s tier=%s required_tier=%s\n",
		*exitID, statusLabel(status, *exitID), *exitTier, *requiredTier)
}

func statusLabel(status map[string]string, id string) string {
	key := strings.ToLower(strings.TrimSpace(id))
	if s := status[key]; s != "" {
		return s
	}
	return "NORMAL (not listed)"
}
