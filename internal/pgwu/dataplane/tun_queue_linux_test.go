//go:build linux

package dataplane

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// Run in an empty user/network namespace with TUN support.
func TestOwnedTUNTransmitQueueLength(t *testing.T) {
	if os.Getenv("LODESTAR_TEST_TUN_QUEUE") != "1" {
		t.Skip("requires a dedicated, empty network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatalf("requires only loopback, got %v, %v", links, err)
	}
	ctl, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(ctl) })
	queue := func(name string) uint32 {
		t.Helper()
		req, err := unix.NewIfreq(name)
		if err == nil {
			err = unix.IoctlIfreq(ctl, unix.SIOCGIFTXQLEN, req)
		}
		if err != nil {
			t.Fatal(err)
		}
		return req.Uint32()
	}
	ip := func(args ...string) {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	open := func(name string, tx uint16, multi, first bool) packetDevice {
		t.Helper()
		dev, err := openPacketDevice(name, 1400, tx, multi, first)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dev.Close() })
		return dev
	}
	ip("tuntap", "add", "dev", "tqreference", "mode", "tun")
	t.Cleanup(func() { ip("link", "delete", "tqreference") })
	wantDefault := queue("tqreference")
	zero := open("tqzero", 0, false, true)
	if got := queue(zero.Name()); got != wantDefault {
		t.Fatalf("zero set %d, kernel default %d", got, wantDefault)
	}
	_ = zero.Close()
	if _, err := net.InterfaceByName("tqzero"); err == nil {
		t.Fatal("zero-config TUN survived last close")
	}
	ip("link", "set", "dev", "tqreference", "txqueuelen", "731")
	if dev, err := openPacketDevice("tqreference", 1400, 4096, false, true); err == nil {
		_ = dev.Close()
		t.Fatal("claimed existing interface for explicit queue length")
	}
	if got := queue("tqreference"); got != 731 {
		t.Fatalf("modified independent TUN to %d", got)
	}
	legacy := open("tqreference", 0, false, true)
	if got := queue(legacy.Name()); got != 731 {
		t.Fatalf("legacy attach changed independent queue to %d", got)
	}
	_ = legacy.Close()
	first := open("tqmulti", 4096, true, true)
	if got := queue(first.Name()); got != 4096 {
		t.Fatalf("got %d, want 4096", got)
	}
	// A later queue-fd attachment must not reset an operator's later adjustment.
	const adjusted = 3072
	ip("link", "set", "dev", first.Name(), "txqueuelen", strconv.Itoa(adjusted))
	next := open("tqmulti", 4096, true, false)
	if got := queue(next.Name()); got != adjusted {
		t.Fatalf("second attachment changed queue length to %d", got)
	}
	_ = next.Close()
	_ = first.Close()
	if _, err := net.InterfaceByName("tqmulti"); err == nil {
		t.Fatal("multi-queue TUN survived last close")
	}
	t.Logf("kernel default %d, owned requested 4096, later attach retained %d, existing TUN retained 731", wantDefault, adjusted)
}
