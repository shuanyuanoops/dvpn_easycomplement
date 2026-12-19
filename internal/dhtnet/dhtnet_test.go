package dhtnet

import (
	"net"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}

func TestNetworkedPutGet(t *testing.T) {
	a1, a2, a3 := freeAddr(t), freeAddr(t), freeAddr(t)
	n1, err := New(a1, []string{a2, a3})
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()
	n2, err := New(a2, []string{a1, a3})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	n3, err := New(a3, []string{a1, a2})
	if err != nil {
		t.Fatal(err)
	}
	defer n3.Close()

	n1.Put("relay:entry-0", []byte("10.0.0.1:9000"), 2)
	time.Sleep(100 * time.Millisecond)
	got, err := n3.Get("relay:entry-0", 2)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "10.0.0.1:9000" {
		t.Fatalf("got %q", got)
	}
}

func TestJoinDiscoversPeers(t *testing.T) {
	a1, a2, a3 := freeAddr(t), freeAddr(t), freeAddr(t)
	n1, err := New(a1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()
	n2, err := New(a2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	if err := n2.Join(a1); err != nil {
		t.Fatal(err)
	}
	n3, err := New(a3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n3.Close()
	if err := n3.Join(a2); err != nil {
		t.Fatal(err)
	}

	n2.Put("relay:middle-0", []byte("10.0.0.2:9000"), 2)
	time.Sleep(100 * time.Millisecond)
	got, err := n3.Get("relay:middle-0", 2)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "10.0.0.2:9000" {
		t.Fatalf("got %q", got)
	}
}

func TestJoinRecordsListenAddrAndDeduplicates(t *testing.T) {
	a1, a2 := freeAddr(t), freeAddr(t)
	n1, err := New(a1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()
	n2, err := New(a2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()

	if err := n2.Join(a1); err != nil {
		t.Fatal(err)
	}
	if err := n2.Join(a1); err != nil {
		t.Fatal(err)
	}
	n1.mu.RLock()
	p1 := append([]string(nil), n1.Peers...)
	n1.mu.RUnlock()
	if len(p1) != 1 || p1[0] != a2 {
		t.Fatalf("n1.Peers = %v, want [%s] (listen addr, not ephemeral RPC port)", p1, a2)
	}
	n2.mu.RLock()
	p2 := append([]string(nil), n2.Peers...)
	n2.mu.RUnlock()
	if len(p2) != 1 || p2[0] != a1 {
		t.Fatalf("n2.Peers = %v, want [%s]", p2, a1)
	}
}

func TestGetMissingKeyDoesNotDeadlockRing(t *testing.T) {
	a1, a2, a3 := freeAddr(t), freeAddr(t), freeAddr(t)
	n1, err := New(a1, []string{a2, a3})
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()
	n2, err := New(a2, []string{a1, a3})
	if err != nil {
		t.Fatal(err)
	}
	defer n2.Close()
	n3, err := New(a3, []string{a1, a2})
	if err != nil {
		t.Fatal(err)
	}
	defer n3.Close()

	start := time.Now()
	if _, err := n1.Get("missing:key", 3); err == nil {
		t.Fatal("expected error for missing key")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("missing key lookup stalled/deadlocked for %v", elapsed)
	}
}

func TestRecordExpiry(t *testing.T) {
	a1 := freeAddr(t)
	n1, err := New(a1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer n1.Close()

	n1.PutWithTTL("ephemeral:k", []byte("v1"), 1, 80*time.Millisecond)
	got, err := n1.Get("ephemeral:k", 1)
	if err != nil || string(got) != "v1" {
		t.Fatalf("expected v1 before expiry, got %q err=%v", got, err)
	}
	time.Sleep(110 * time.Millisecond)
	if _, err := n1.Get("ephemeral:k", 1); err == nil {
		t.Fatal("expired record was still returned")
	}
}
