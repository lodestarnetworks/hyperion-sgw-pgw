//go:build linux

package fastpath

import (
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

// programCost is the mean in-kernel run time of one packet, timed by
// BPF_PROG_TEST_RUN with a fresh copy of the frame each run (the programs
// rewrite it, so a repeated run would see its own output).
func programCost(t *testing.T, program *ebpf.Program, frame []byte, want uint32, runs int) time.Duration {
	t.Helper()
	var total time.Duration
	for range runs {
		action, spent, err := program.Benchmark(frame, 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if action != want {
			t.Fatalf("action %d, want %d", action, want)
		}
		total += spent
	}
	return total / time.Duration(runs)
}

// The cost of each forwarding decision in both hooks, for a single-bearer
// PDN and for an IMS-style PDN with dedicated bearers (classification
// scans its seven downlink filters in the worst case). It records numbers
// for the handoff rather than asserting them.
func TestKernelProgramCostPerPacket(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	allowTestEgress(t, backend)
	store := rules.NewStoreWithLimit(4)
	single := testSession()
	single.CPSEID, single.UPSEID = 71, 8
	single.Local.TEID, single.Remote.TEID = 0x3000, 0x4000
	single.UEIPv4 = testUE4.Next()
	single.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:1:3::/64")
	single = createTFTSession(t, store, single)
	// An APN-AMBR the test cannot exhaust, so every run takes the full path.
	ims := tftSession()
	ims.APNAMBR.UplinkBPS, ims.APNAMBR.DownlinkBPS = 100_000_000_000, 100_000_000_000
	tft := createTFTSession(t, store, ims)
	backend.ReconcileSession(single)
	backend.ReconcileSession(tft)
	if counters := backend.Counters(); counters.ActiveSessions != 2 || counters.SyncFailures != 0 {
		t.Fatalf("sessions not installed: %+v", counters)
	}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"single-bearer uplink IPv4", uplinkFrame(testSGW, 0, 0x30, 255, single.Local.TEID, transportPacket(single.UEIPv4, testServer, 17, 0, 4000, 5000, 1300))},
		{"single-bearer downlink IPv4", ethernet(0x0800, transportPacket(testServer, single.UEIPv4, 17, 0, 5000, 4000, 1300))},
		{"dedicated bearer uplink (filter check)", uplinkFrame(testSGW, 0, 0x30, 255, voiceTEID, transportPacket(testUE4, testServer, 17, 0xb8, 50000, 4000, 1300))},
		{"downlink to the voice bearer (first filter)", ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 4000, 50000, 1300))},
		{"downlink to the default bearer (all filters)", ethernet(0x0800, transportPacket(netip.MustParseAddr("10.197.1.1"), testUE4, 17, 0, 9000, 9001, 1300))},
	}
	for _, test := range cases {
		tcx := programCost(t, backend.objects.PgwuIngress, test.frame, tcxPass, 20_000)
		xdp := programCost(t, backend.objects.PgwuXdp, test.frame, xdpRedirect, 20_000)
		t.Logf("%-46s TCX %4d ns  XDP %4d ns per packet", test.name, tcx.Nanoseconds(), xdp.Nanoseconds())
	}
}
