package tun

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// Exercise a blocked reverse reader, exclusive ownership, and reopening the
// identical device name. The device only exists in a throwaway netns.
func TestExitTUNHandoff(t *testing.T) {
	if os.Getenv("DVPN_HANDOFF_CHILD") != "1" {
		if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
			t.Skip("user/net namespaces unavailable")
		}
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			t.Skip("no TUN")
		}
		cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestExitTUNHandoff$", "-test.timeout=10s")
		cmd.Env = append(os.Environ(), "DVPN_HANDOFF_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("handoff: %v %s", err, out)
		}
		return
	}
	for range 3 {
		dev, err := OpenInterruptible("dvpn-sa")
		if err != nil {
			t.Fatal(err)
		}
		if other, err := OpenInterruptible("dvpn-sa"); err == nil {
			other.Close()
			t.Fatal("two owners")
		}
		stopped := make(chan error, 1)
		go func() { _, err := dev.Read(make([]byte, 1500)); stopped <- err }()
		time.Sleep(30 * time.Millisecond)
		select {
		case <-stopped:
			t.Fatal("read did not block")
		default:
		}
		if err = dev.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err = <-stopped:
			if err == nil {
				t.Fatal("read after close")
			}
		case <-time.After(time.Second):
			t.Fatal("reverse loop stuck")
		}
	}
}
