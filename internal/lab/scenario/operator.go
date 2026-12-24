package scenario

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"dvpn-sim/internal/escrow"
	"dvpn-sim/internal/privroute"
	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/torpath"
)

type relayLaunch struct {
	PID    int
	Config DPStartInfraReq
}

// Operator actions run in a separate process. Only the signed-in transaction
// sender owns the stake. Never copy private participant files into the Lab.
func Operator(ctx context.Context, l *escrow.LabChain, run, id, dir, action string, amount uint64) error {
	n := externalNumber(id)
	if n == 0 || dir == "" {
		return errors.New("provide -id relay-6 or later, and -dir")
	}
	run, err := filepath.Abs(run)
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	keyFile := filepath.Join(dir, "owner.key")
	priv := filepath.Join(dir, "node.json")
	descFile := filepath.Join(dir, "descriptor.json")
	if action == "init" {
		if err = os.Mkdir(dir, 0700); err != nil {
			return err
		}
		who, err := escrow.CreateLabKey(keyFile)
		if err != nil {
			return err
		}
		addr := fmt.Sprintf("10.202.0.1:%d", 18400+n)
		p, err := setup.New(id, "relay", addr, "10.97.0.1/24")
		if err != nil {
			return err
		}
		if err = p.Save(priv); err != nil {
			return err
		}
		desc := privroute.RelayDescriptor{Pub: p.Pub(), ReceiptPub: p.ReceiptPub(), Addr: addr, AS: "AS" + strconv.Itoa(n), OperatorID: who, Tier: "standard", Status: torpath.StatusNormal, MaxPaths: 4}
		raw, _ := json.Marshal(desc)
		if err = os.WriteFile(descFile, raw, 0600); err != nil {
			return err
		}
		fmt.Println(who)
		return nil
	}
	k, err := escrow.LoadLabKey(keyFile)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(descFile)
	if err != nil {
		return err
	}
	var d privroute.RelayDescriptor
	if json.Unmarshal(raw, &d) != nil || d.OperatorID != k.AddressHex() || d.AS != "AS"+strconv.Itoa(n) {
		return errors.New("operator identity mismatch")
	}
	node := hex.EncodeToString(d.ReceiptPub)
	hash := escrow.Keccak256(raw)
	if action == "serve" {
		return serveOperator(ctx, run, id, priv)
	}
	if action == "register" {
		b, err := l.Bond(ctx, node)
		if err != nil {
			return err
		}
		if b.Descriptor != hash || b.Owner != d.OperatorID {
			tx, err := l.Operate(ctx, k, action, node, hash, 0)
			if err != nil {
				return err
			}
			fmt.Println(tx.TransactionHash)
		}
		joins := filepath.Join(run, "joins")
		if err = os.MkdirAll(joins, 0700); err != nil {
			return err
		}
		file := filepath.Join(joins, id+".json")
		if old, err := os.ReadFile(file); err == nil && string(old) == string(raw) {
			return nil
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(raw)
		return err
	}
	if action != "status" {
		tx, err := l.Operate(ctx, k, action, node, hash, amount)
		if err != nil {
			return err
		}
		fmt.Println(tx.TransactionHash)
	}
	b, err := l.Bond(ctx, node)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(b)
}

func serveOperator(ctx context.Context, run, id, priv string) error {
	file := filepath.Join(run, "relays", id, "launch.json")
	var launch relayLaunch
	for i := 0; i < 50; i++ {
		raw, err := os.ReadFile(file)
		if err == nil && json.Unmarshal(raw, &launch) == nil && launch.PID > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if launch.PID <= 0 {
		return errors.New("register and stake at least 1000 before serving")
	}
	socket := filepath.Join(run, "ipc", id+".sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	args, env := relayArgs(run, id, priv, launch.Config)
	cmd := exec.Command("nsenter", append([]string{"-t", strconv.Itoa(launch.PID), "-U", "-n", "--preserve-credentials", "--", filepath.Join(run, "bin", "matrixlab")}, args...)...)
	log, err := os.OpenFile(filepath.Join(run, "logs", id+".log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Env = append(cleanProxyEnv(os.Environ()), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if n, _ := conn.Read(b[:]); n == 1 {
				switch b[0] {
				case 1:
					cmd.Process.Signal(syscall.SIGUSR1)
				case 2:
					cmd.Process.Signal(syscall.SIGUSR2)
				}
			}
			conn.Close()
		}
	}()
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-stop.Done():
		case <-tick.C:
			if _, err = os.Stat(filepath.Join(run, "ipc", "dp.sock")); err == nil && syscall.Kill(launch.PID, 0) == nil {
				continue
			}
		}
		cmd.Process.Signal(syscall.SIGTERM)
		return <-done
	}
}
