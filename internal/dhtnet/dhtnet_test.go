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
