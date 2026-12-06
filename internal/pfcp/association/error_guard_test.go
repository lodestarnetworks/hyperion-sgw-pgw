package association

import (
	"net/netip"
	"testing"
	"time"
)

func TestErrorGuardRequiresCurrentReplayOfEveryPeer(t *testing.T) {
	now := time.Unix(40000, 0)
	m, err := New(Config{Timeout: time.Second, GraceWindow: time.Minute, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	a, b := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
	peers := []netip.Addr{a, b}
	check := func(want bool) {
		t.Helper()
		sent := false
		m.WithReconciled(peers, func(uint64) { sent = true })
		if sent != want {
			t.Fatalf("guard = %t, want %t", sent, want)
		}
	}
	check(false)
	for _, ip := range peers {
		m.Setup(ip, ip, "", now)
	}
	check(false)
	old := m.SetupEpoch(a)
	m.ConfirmReplay(a, old)
	check(false)
	m.ConfirmReplay(b, m.SetupEpoch(b))
	check(true)
	m.Setup(a, a, "", now.Add(time.Minute))
	m.ConfirmReplay(a, old)
	check(false)
	m.Complete(a)
	check(false)
	m.ConfirmReplay(a, m.SetupEpoch(a))
	check(true)
	now = now.Add(2 * time.Second)
	check(false)
	m.Sweep()
	check(false)
}
