//go:build linux

package fastpath

import (
	"testing"
	"time"

	"github.com/cilium/ebpf"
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

// The cost of one G-PDU rewrite in both hooks, without and with a QER
// bucket (a QCI 1 bearer's MBR). It records numbers for the handoff rather
// than asserting them.
func TestKernelProgramCostPerPacket(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	allowXDPEgress(t, &objects, testEgress)
	setTestEgress(t, &objects, 1, nil)
	frame := policedPacket(t, 1300)
	plainTCX := programCost(t, objects.SgwuAccessIngress, frame, 0, 20_000)
	plainXDP := programCost(t, objects.SgwuAccessXdp, frame, xdpRedirect, 20_000)
	// A rate no test packet can exhaust: every packet takes the bucket path.
	policeTestRule(t, &objects, map[uint32]uint64{1: 100_000_000_000}, 100*time.Millisecond)
	policedTCX := programCost(t, objects.SgwuAccessIngress, frame, 0, 20_000)
	policedXDP := programCost(t, objects.SgwuAccessXdp, frame, xdpRedirect, 20_000)
	t.Logf("%-28s TCX %4d ns  XDP %4d ns per packet", "G-PDU rewrite", plainTCX.Nanoseconds(), plainXDP.Nanoseconds())
	t.Logf("%-28s TCX %4d ns  XDP %4d ns per packet", "G-PDU rewrite with an MBR", policedTCX.Nanoseconds(), policedXDP.Nanoseconds())
}
