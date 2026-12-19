package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/sampling"
)

func testTCPPacket(t *testing.T, src, dst string, sport, dport uint16, flags byte, payload []byte) []byte {
	t.Helper()
	srcIP := net.ParseIP(src).To4()
	dstIP := net.ParseIP(dst).To4()
	if srcIP == nil || dstIP == nil {
		t.Fatalf("bad test IPs %q %q", src, dst)
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	total := 20 + 20 + len(payload)
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], srcIP)
	copy(ip[16:20], dstIP)
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 0x50
	tcp[13] = flags
	return append(append(ip, tcp...), payload...)
}

func TestFlowTrackerClassifiesTCPFlows(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := newFlowTracker("sess", "client", "exit", 1)
	tr.ObserveForward(testTCPPacket(t, "10.0.0.1", "10.0.0.2", 40000, 80, 0x02, nil), now)
	tr.ObserveReverse(testTCPPacket(t, "10.0.0.2", "10.0.0.1", 80, 40000, 0x12, nil), now.Add(time.Millisecond))
	tr.ObserveForward(testTCPPacket(t, "10.0.0.1", "10.0.0.2", 40000, 80, 0x18, []byte("GET / HTTP/1.1\r\n\r\n")), now.Add(2*time.Millisecond))
	tr.ObserveReverse(testTCPPacket(t, "10.0.0.2", "10.0.0.1", 80, 40000, 0x18, []byte("HTTP/1.1 200 OK\r\n\r\nbody")), now.Add(3*time.Millisecond))

	candidates := tr.Candidates(now.Add(3*time.Second), 2*time.Second)
	if len(candidates) != 1 {
		t.Fatalf("candidates=%d, want 1", len(candidates))
	}
	c := candidates[0]
	if c.Result != sampling.SuccessObserved {
		t.Fatalf("result=%s, want SUCCESS_OBSERVED", c.Result)
	}
	if c.ResponseBytes == 0 || c.RequestBytes == 0 {
		t.Fatalf("request/response bytes=%d/%d", c.RequestBytes, c.ResponseBytes)
	}
	if c.FlowID == "" || c.ExitID != "exit" || c.Session != "sess" {
		t.Fatalf("bad candidate bindings: %+v", c)
	}
	// The candidate must not carry the literal destination address.
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), "10.0.0.2") || strings.Contains(string(b), "10.0.0.1") {
		t.Fatalf("candidate leaked an IP address: %s", b)
	}
}

func TestFlowTrackerNoResponseAndReset(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := newFlowTracker("sess", "client", "exit", 1)
	tr.ObserveForward(testTCPPacket(t, "10.0.0.1", "10.0.0.2", 40001, 80, 0x02, nil), now)
	tr.ObserveForward(testTCPPacket(t, "10.0.0.1", "10.0.0.2", 40002, 80, 0x02, nil), now)
	tr.ObserveReverse(testTCPPacket(t, "10.0.0.2", "10.0.0.1", 80, 40002, 0x14, nil), now.Add(time.Millisecond))

	candidates := tr.Candidates(now.Add(3*time.Second), 2*time.Second)
	if len(candidates) != 2 {
		t.Fatalf("candidates=%d, want 2", len(candidates))
	}
	byResult := map[sampling.Result]int{}
	for _, c := range candidates {
		byResult[c.Result]++
	}
	if byResult[sampling.NoResponse] != 1 || byResult[sampling.ConnectionFailed] != 1 {
		t.Fatalf("results=%v", byResult)
	}
}

func TestFlowTrackerIgnoresNonTCP(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := newFlowTracker("sess", "client", "exit", 1)
	udp := make([]byte, 28)
	udp[0] = 0x45
	binary.BigEndian.PutUint16(udp[2:4], 28)
	udp[9] = 17
	tr.ObserveForward(udp, now)
	tr.ObserveForward([]byte{0x60}, now)
	if got := tr.Candidates(now.Add(time.Second), time.Second); len(got) != 0 {
		t.Fatalf("candidates=%d, want 0", len(got))
	}
}

func TestFlowTrackerWriteOutputs(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := newFlowTracker("sess", "client", "exit", 1)
	tr.ObserveForward(testTCPPacket(t, "10.0.0.1", "10.0.0.2", 40003, 80, 0x02, nil), now)
	tr.ObserveReverse(testTCPPacket(t, "10.0.0.2", "10.0.0.1", 80, 40003, 0x18, []byte("ok")), now.Add(time.Millisecond))

	dir := t.TempDir()
	candPath := filepath.Join(dir, "candidates.json")
	commitPath := filepath.Join(dir, "commitment.json")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.WriteOutputs(candPath, commitPath, "basic", priv, now.Add(time.Second), 2*time.Second); err != nil {
		t.Fatal(err)
	}
	var candidates []sampling.Candidate
	b, err := os.ReadFile(candPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &candidates); err != nil {
		t.Fatal(err)
	}
	tree, err := sampling.BuildTree(candidates)
	if err != nil {
		t.Fatal(err)
	}
	var commitment sampling.Commitment
	b, err = os.ReadFile(commitPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &commitment); err != nil {
		t.Fatal(err)
	}
	if commitment.Root != tree.Root || commitment.Count != len(candidates) {
		t.Fatalf("commitment root/count=%s/%d, want %s/%d", commitment.Root, commitment.Count, tree.Root, len(candidates))
	}
	if err := commitment.Verify(pub); err != nil {
		t.Fatalf("commitment verify: %v", err)
	}
}
