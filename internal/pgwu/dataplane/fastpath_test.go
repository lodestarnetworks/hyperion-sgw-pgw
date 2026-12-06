package dataplane

import (
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

type fakeFastPath struct {
	reconciled []rules.Session
	deleted    []uint64
	usage      []FastPathUsage
	counters   FastPathCounters
	closed     bool
}

func (f *fakeFastPath) ReconcileSession(s rules.Session) { f.reconciled = append(f.reconciled, s) }
func (f *fakeFastPath) DeleteSession(id uint64)          { f.deleted = append(f.deleted, id) }
func (f *fakeFastPath) Usage() []FastPathUsage           { return f.usage }
func (f *fakeFastPath) Counters() FastPathCounters       { return f.counters }
func (f *fakeFastPath) Mode() string                     { return "ebpf-tcx" }
func (f *fakeFastPath) Close() error                     { f.closed = true; return nil }

func fastPathTestSession(volume bool, threshold uint64) rules.Session {
	return rules.Session{
		UPSEID: 5, Revision: 1, UEIPv4: netip.MustParseAddr("10.251.0.2"),
		Local:          rules.Tunnel{TEID: 1, IP: netip.MustParseAddr("10.199.3.2")},
		Remote:         rules.Tunnel{TEID: 2, IP: netip.MustParseAddr("10.199.3.1")},
		UplinkGateOpen: true, DownlinkGateOpen: true, QERID: 1, URRID: 3,
		MeasureVolume: volume, UsageReportingThreshold: threshold,
	}
}

// PFCP usage reports (TS 29.244 clause 5.2.2) must carry one total per URR
// whichever path forwarded the bearer's packets.
func TestUsageMergesKernelFastPathIntoPortableMeters(t *testing.T) {
	engine := newPolicyEngine(time.Second)
	session := fastPathTestSession(true, 1000)
	engine.reconcileSession(session)
	matched := rules.PacketRule{UPSEID: 5, Revision: 1, QERID: 1, URRID: 3, MeasureVolume: true, UplinkGateOpen: true, DownlinkGateOpen: true}
	portableLast := time.Unix(2000, 0)
	engine.recordUsage(matched, true, 400, time.Unix(1000, 0))
	engine.recordUsage(matched, false, 300, portableLast)
	kernelFirst, kernelLast := time.Unix(900, 0), time.Unix(3000, 0)
	merged := engine.usageSnapshotWith([]FastPathUsage{
		{UPSEID: 5, URRID: 3, UplinkPackets: 10, DownlinkPackets: 20, UplinkBytes: 1500, DownlinkBytes: 2500,
			FirstPacket: kernelFirst, LastPacket: kernelLast},
		{UPSEID: 99, URRID: 3, UplinkPackets: 7}, // no portable meter: never reported
	})
	if len(merged) != 1 {
		t.Fatalf("merged %d meters, want 1: %#v", len(merged), merged)
	}
	got := merged[0]
	if got.UplinkPackets != 11 || got.DownlinkPackets != 21 || got.UplinkBytes != 1900 || got.DownlinkBytes != 2800 {
		t.Fatalf("unexpected merged volume %#v", got)
	}
	if got.ThresholdEvents != 4 || !got.FirstPacket.Equal(kernelFirst) || !got.LastPacket.Equal(kernelLast) {
		t.Fatalf("unexpected merged events or times %#v", got)
	}

	// A URR that only counts packets never gains kernel bytes.
	packetsOnly := newPolicyEngine(time.Second)
	packetsOnly.reconcileSession(fastPathTestSession(false, 0))
	merged = packetsOnly.usageSnapshotWith([]FastPathUsage{{UPSEID: 5, URRID: 3, UplinkPackets: 2, UplinkBytes: 99}})
	if len(merged) != 1 || merged[0].UplinkPackets != 2 || merged[0].UplinkBytes != 0 {
		t.Fatalf("packet-only URR merge %#v", merged)
	}
}

func TestForwarderDrivesFastPathAndFoldsCounters(t *testing.T) {
	fast := &fakeFastPath{counters: FastPathCounters{
		UplinkPackets: 3, UplinkBytes: 300, DownlinkPackets: 5, DownlinkBytes: 500, RateDrops: 2, RewriteErrors: 1,
	}}
	f := &Forwarder{rules: rules.NewStore(), tun: &memoryDevice{}, policy: newPolicyEngine(time.Second), closed: make(chan struct{})}
	f.SetFastPath(fast)
	session := fastPathTestSession(true, 0)
	f.ReconcileSession(session)
	f.DeleteSession(session.UPSEID)
	if len(fast.reconciled) != 1 || fast.reconciled[0].UPSEID != 5 || len(fast.deleted) != 1 || fast.deleted[0] != 5 {
		t.Fatalf("fast path not driven by the observer: %#v %#v", fast.reconciled, fast.deleted)
	}
	if f.Mode() != "portable-go/tun+ebpf-tcx" {
		t.Fatalf("mode %q", f.Mode())
	}
	c := f.Counters()
	if c.FastPath.UplinkPackets != 3 || c.UplinkRXPackets != 3 || c.UplinkTXPackets != 3 || c.UplinkRXBytes != 300+8*3 ||
		c.UplinkTXBytes != 300 || c.DownlinkRXBytes != 500 || c.DownlinkTXBytes != 500+8*5 || c.ForwardedPackets != 8 ||
		c.ForwardedBytes != 800 || c.QERRateDrops != 2 || c.DroppedPackets != 3 {
		t.Fatalf("fast-path traffic not folded into the totals %#v", c)
	}
	if err := f.Close(); err != nil || !fast.closed {
		t.Fatalf("closing the forwarder did not close the fast path: %v", err)
	}
}

type sessionFastPath struct {
	fakeFastPath
	asked []uint64
}

func (f *sessionFastPath) SessionUsage(upSEID uint64) []FastPathUsage {
	f.asked = append(f.asked, upSEID)
	var out []FastPathUsage
	for _, share := range f.usage {
		if share.UPSEID == upSEID {
			out = append(out, share)
		}
	}
	return out
}

// Immediate usage reports (Query URR, Session Deletion) measure one session,
// both paths merged, without walking every meter.
func TestSessionUsageMeasuresOneSessionWithKernelShare(t *testing.T) {
	fast := &sessionFastPath{fakeFastPath: fakeFastPath{usage: []FastPathUsage{
		{UPSEID: 5, URRID: 3, UplinkPackets: 10, UplinkBytes: 1500},
		{UPSEID: 6, URRID: 3, UplinkPackets: 70, UplinkBytes: 7000},
	}}}
	f := &Forwarder{rules: rules.NewStore(), tun: &memoryDevice{}, policy: newPolicyEngine(time.Second), closed: make(chan struct{})}
	f.SetFastPath(fast)
	first := fastPathTestSession(true, 0)
	second := first
	second.UPSEID = 6
	f.ReconcileSession(first)
	f.ReconcileSession(second)
	f.policy.recordUsage(rules.PacketRule{UPSEID: 5, Revision: 1, QERID: 1, URRID: 3, MeasureVolume: true, UplinkGateOpen: true, DownlinkGateOpen: true},
		false, 300, time.Unix(1000, 0))
	got := f.SessionUsage(5)
	if len(got) != 1 || got[0].UPSEID != 5 || got[0].UplinkBytes != 1500 || got[0].DownlinkBytes != 300 || got[0].UplinkPackets != 10 || got[0].DownlinkPackets != 1 {
		t.Fatalf("session usage %#v", got)
	}
	if len(fast.asked) != 1 || fast.asked[0] != 5 {
		t.Fatalf("kernel asked for %v", fast.asked)
	}
}
