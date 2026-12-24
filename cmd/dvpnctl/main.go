// dvpnctl belongs to the local lab. No private keys in flags, stdout or the browser.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/lab/scenario"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("use key, review, vote, wallet, buy, refund, relay inspect or explore")
	}
	op := os.Args[1]
	f := flag.NewFlagSet(op, flag.ExitOnError)
	rpc := f.String("rpc", "", "http://127.0.0.1:PORT")
	contract := f.String("contract", "", "public LabTreasury address")
	query := f.String("q", "", "transaction hash or block number")
	end := f.Uint64("end", 0, "last block of page")
	listen := f.String("listen", "127.0.0.1:0", "read-only explorer")
	root := f.String("run", ".", "lab run directory")
	key := f.String("key", "", "local signer file")
	dir := f.String("dir", "", "private wallet or operator directory")
	index := f.Int("index", -1, "service member index")
	action := f.String("action", "", "credit / pause / resume / grace or relay action")
	target := f.String("to", "", "credit recipient")
	n := f.Uint64("nonce", ^uint64(0), "current governance nonce")
	amount := f.Uint64("amount", 0, "credits, stake or grace seconds")
	count := f.Uint("count", 0, "vouchers")
	source := f.String("source", "buyer", "buyer or refund")
	id := f.String("id", "", "request ID")
	f.Parse(os.Args[2:])
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if op == "explore" {
		return scenario.ServeExplorer(*listen, *rpc, *contract)
	}
	if op == "inspect" {
		page, err := escrow.Inspect(ctx, *rpc, *contract, *query, *end)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(page)
	}
	if op == "key" {
		pub, err := escrow.CreateLabKey(*key)
		if err == nil {
			fmt.Println(pub)
		}
		return err
	}
	if op == "wallet" {
		return escrow.InitWallet(*dir)
	}
	if op == "refund" {
		return escrow.ClaimWallet(ctx, *dir)
	}
	chain, err := escrow.OpenLab(ctx, filepath.Join(*root, "network.json"))
	if err != nil {
		return err
	}
	switch op {
	case "relay":
		return scenario.Operator(ctx, chain, *root, *id, *dir, *action, *amount)
	case "review", "vote":
		k, err := escrow.LoadLabKey(*key)
		if err != nil {
			return err
		}
		if op == "review" {
			return chain.ServeReview(k, filepath.Join(*root, "ipc", fmt.Sprintf("v%d.sock", *index)), *index)
		}
		tx, err := chain.Vote(ctx, k, *n, *action, *target, *amount)
		if err != nil {
			return err
		}
		nonce, err := chain.Nonce(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"tx": tx.TransactionHash, "nonce": nonce, "executed": nonce != *n})
	case "buy":
		if *count < 1 || *count > 50 || *id == "" {
			return errors.New("provide -id and -count 1..50")
		}
		return chain.Buy(ctx, *root, *dir, *source, *id, uint32(*count))
	}
	return errors.New("unknown command")
}
