package dataplane

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestQuotaReservationsAcrossWorkersAndRenewal(t *testing.T) {
	p := newPolicyEngine(time.Second)
	now := time.Unix(1700000000, 0)
	s := fastPathTestSession(true, 1000)
	s.QuotaURRID = 90
	s.QuotaURRs = []rules.QuotaURR{{URRID: 90, Generation: 1, HasVolumeQuota: true, VolumeQuota: 100, VolumeThreshold: 70}}
	p.reconcileQuotas(s, now)
	rule := defaultPacketRule(s)
	rule.QuotaURRID = 90
	var wg sync.WaitGroup
	granted := make(chan quotaReservation, 64)
	for n := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, ok := p.reserveQuota(rule, n%2 == 0, 10, now); ok {
				granted <- r
			}
		}()
	}
	wg.Wait()
	close(granted)
	var pending []quotaReservation
	for r := range granted {
		pending = append(pending, r)
	}
	if len(pending) != 10 {
		t.Fatalf("admitted %d packets against a 100-byte grant", len(pending))
	}
	pending[0].finish(false, now)
	r, ok := p.reserveQuota(rule, true, 10, now)
	if !ok {
		t.Fatal("a failed write consumed credit")
	}
	for _, sent := range pending[1:] {
		sent.finish(true, now)
	}
	m := p.quotaSnapshot(s.UPSEID, now)[0]
	if m.UplinkBytes+m.DownlinkBytes != 90 || m.QuotaEvents != pfcp.UsageReportTriggerVolumeThreshold {
		t.Fatalf("incorrect committed spend: %+v", m)
	}
	s.Revision++
	s.QuotaURRs[0].Generation++
	s.QuotaURRs[0].VolumeQuota = 20
	s.QuotaURRs[0].VolumeThreshold = 0
	p.reconcileQuotas(s, now)
	r.finish(true, now)
	if _, ok := p.reserveQuota(rule, true, 1, now); ok {
		t.Fatal("stale rule obtained new credit")
	}
	rule.Revision = s.Revision
	r, ok = p.reserveQuota(rule, false, 20, now)
	if !ok {
		t.Fatal("late completion charged against renewed allowance")
	}
	r.finish(true, now)
	if _, ok := p.reserveQuota(rule, true, 1, now); ok {
		t.Fatal("forwarding continued past quota")
	}
	m = p.quotaSnapshot(s.UPSEID, now)[0]
	if m.UplinkBytes+m.DownlinkBytes != 120 || m.QuotaEvents != pfcp.UsageReportTriggerVolumeQuota || m.QuotaGeneration != 2 {
		t.Fatalf("incorrect renewed spend: %+v", m)
	}
}

func TestQuotaTimeStartsOnFirstPacket(t *testing.T) {
	now := time.Unix(1700000000, 0)
	p := newPolicyEngine(time.Second)
	s := fastPathTestSession(true, 1000)
	s.QuotaURRID = 90
	s.QuotaURRs = []rules.QuotaURR{{URRID: 90, Generation: 1, HasTimeQuota: true, TimeQuota: 10, TimeThreshold: 6}}
	p.reconcileQuotas(s, now)
	now = now.Add(time.Hour)
	if m := p.quotaSnapshot(s.UPSEID, now)[0]; m.QuotaEvents != 0 {
		t.Fatal("idle time spent before first packet")
	}
	rule := defaultPacketRule(s)
	rule.QuotaURRID = 90
	r, ok := p.reserveQuota(rule, false, 100, now)
	if !ok {
		t.Fatal("first packet was denied")
	}
	r.finish(true, now)
	if m := p.quotaSnapshot(s.UPSEID, now.Add(6*time.Second))[0]; m.QuotaEvents != pfcp.UsageReportTriggerTimeThreshold {
		t.Fatalf("time threshold: %+v", m)
	}
	if _, ok := p.reserveQuota(rule, true, 10, now.Add(10*time.Second)); ok {
		t.Fatal("expired timed grant authorized another packet")
	}
}

func TestChargedForwardingAndRestore(t *testing.T) {
	store := rules.NewStore()
	s := fastPathTestSession(true, 1000)
	s.CPSEID = 19
	s.QuotaURRID = 90
	s.QuotaURRs = []rules.QuotaURR{{URRID: 90, Generation: 1, HasVolumeQuota: true, VolumeQuota: 40}}
	fast := &fakeFastPath{}
	f := &Forwarder{rules: store, policy: newPolicyEngine(time.Second), fastPath: fast}
	store.SetObserver(f)
	current, err := store.Create(s)
	if err != nil {
		t.Fatal(err)
	}
	packet := ipv4Packet(netip.MustParseAddr("192.0.2.44"), s.UEIPv4, nil)
	fail := true
	sent := 0
	f.sendGTP = func([]byte, netip.AddrPort, pfcp.TransportMark) error {
		if fail {
			return errors.New("test write")
		}
		sent++
		return nil
	}
	f.handleTunnel(packet)
	fail = false
	for range 3 {
		f.handleTunnel(packet)
	}
	if sent != 2 || f.Counters().QuotaExhausted != 1 || len(fast.reconciled) != 0 {
		t.Fatalf("forwarded %d, counters %+v, offloaded %d", sent, f.Counters(), len(fast.reconciled))
	}
	restored := rules.NewStore()
	copy := &Forwarder{rules: restored, policy: newPolicyEngine(time.Second), fastPath: fast, sendGTP: f.sendGTP}
	if err := restored.Restore([]rules.Session{current}); err != nil {
		t.Fatal(err)
	}
	restored.SetObserver(copy)
	copy.handleTunnel(packet)
	if sent != 2 || !restored.UsageLost(s.UPSEID) || copy.Counters().QuotaExhausted != 1 || len(fast.reconciled) != 0 {
		t.Fatal("recovery reopened charged traffic or offloaded it")
	}
	if _, err := restored.Update(current.UPSEID, current.Revision, func(next *rules.Session) error { next.QuotaURRs[0].Generation++; return nil }); err == nil {
		t.Fatal("renewed lost spend on the recovered session")
	}
	if err := restored.Delete(current.UPSEID, current.Revision); err != nil {
		t.Fatal(err)
	}
	s.CPSEID++
	s.UPSEID++
	if _, err := restored.Create(s); err != nil {
		t.Fatal(err)
	}
	copy.handleTunnel(packet)
	if sent != 3 {
		t.Fatal("fresh PDN failed after releasing restored rules")
	}
}

func TestFinalMeasurementWaitsForChargedSend(t *testing.T) {
	s := fastPathTestSession(true, 1000)
	s.CPSEID = 23
	s.QuotaURRID = 81
	s.QuotaURRs = []rules.QuotaURR{{URRID: 81, Generation: 1, HasVolumeQuota: true, VolumeQuota: 120}}
	store := rules.NewStore()
	started, release := make(chan struct{}), make(chan struct{})
	f := &Forwarder{rules: store, policy: newPolicyEngine(time.Second), sendGTP: func([]byte, netip.AddrPort, pfcp.TransportMark) error { close(started); <-release; return nil }}
	store.SetObserver(f)
	if _, err := store.Create(s); err != nil {
		t.Fatal(err)
	}
	packet := ipv4Packet(netip.MustParseAddr("192.0.2.44"), s.UEIPv4, nil)
	go f.handleTunnel(packet)
	<-started
	gate, ok := f.switchGate(s.UPSEID)
	if !ok {
		t.Fatal("missing final-measurement gate")
	}
	if gate.TryLock() {
		gate.Unlock()
		close(release)
		t.Fatal("final usage sampled before send settled")
	}
	close(release)
	unlock, ok := f.LockPathSwitch(s.UPSEID)
	if !ok {
		t.Fatal("cannot take final measurement")
	}
	defer unlock()
	for _, m := range f.SessionUsage(s.UPSEID) {
		if m.URRID == 81 && m.DownlinkBytes == uint64(len(packet)) {
			return
		}
	}
	t.Fatal("final usage omitted the packet sent before deletion")
}

func TestKernelRejectsOnlineChargingIncludingRestore(t *testing.T) {
	s := fastPathTestSession(true, 1000)
	s.QuotaURRs = []rules.QuotaURR{{URRID: 9, Generation: 1, HasTimeQuota: true, TimeQuota: 20}}
	k := &KernelForwarder{}
	if err := k.Apply(nil, &s); !errors.Is(err, ErrKernelPolicyUnsupported) {
		t.Fatalf("install: %v", err)
	}
	if err := k.ReconcileSessions([]rules.Session{s}); !errors.Is(err, ErrKernelPolicyUnsupported) {
		t.Fatalf("restore: %v", err)
	}
}

func TestDedicatedGrantResumesRemainingVolumeAndTime(t *testing.T) {
	now := time.Unix(1700000000, 0)
	p := newPolicyEngine(time.Second)
	s := fastPathTestSession(true, 1000)
	s.QuotaURRs = []rules.QuotaURR{{URRID: 91, Generation: 1, HasVolumeQuota: true, VolumeQuota: 70, HasTimeQuota: true, TimeQuota: 10, TimeThreshold: 6}}
	dedicated := rules.Bearer{QuotaURRID: 91}
	s.DedicatedBearers = []rules.Bearer{dedicated}
	p.reconcileQuotas(s, now)
	rule := defaultPacketRule(s)
	rule.QuotaURRID = 91
	r, ok := p.reserveQuota(rule, true, 30, now)
	if !ok {
		t.Fatal("first packet was denied")
	}
	r.finish(true, now)
	// An already admitted packet completes after its bearer disappears.
	r, ok = p.reserveQuota(rule, false, 10, now.Add(2*time.Second))
	if !ok {
		t.Fatal("second packet was denied")
	}
	s.DedicatedBearers = nil
	s.Revision++
	p.reconcileQuotas(s, now.Add(3*time.Second))
	r.finish(true, now.Add(4*time.Second))
	if _, ok := p.reserveQuota(rule, true, 10, now.Add(5*time.Second)); ok {
		t.Fatal("retired bearer admitted a packet")
	}
	now = now.Add(time.Hour)
	m := p.quotaSnapshot(s.UPSEID, now)[0]
	if m.QuotaDuration != 3*time.Second || m.UplinkBytes != 30 || m.DownlinkBytes != 10 || m.QuotaEvents != 0 {
		t.Fatalf("unused interval: %+v", m)
	}
	s.DedicatedBearers = []rules.Bearer{dedicated}
	s.Revision++
	p.reconcileQuotas(s, now)
	rule.Revision = s.Revision
	now = now.Add(time.Hour)
	if m := p.quotaSnapshot(s.UPSEID, now)[0]; m.QuotaDuration != 3*time.Second || m.QuotaEvents != 0 {
		t.Fatalf("time charged before traffic resumed: %+v", m)
	}
	r, ok = p.reserveQuota(rule, false, 30, now)
	if !ok {
		t.Fatal("lost remaining volume")
	}
	r.finish(true, now.Add(3*time.Second))
	m = p.quotaSnapshot(s.UPSEID, now.Add(time.Hour))[0]
	if m.QuotaGeneration != 1 || m.QuotaDuration != 6*time.Second || m.UplinkBytes+m.DownlinkBytes != 70 || m.QuotaEvents != pfcp.UsageReportTriggerTimeThreshold|pfcp.UsageReportTriggerVolumeQuota {
		t.Fatalf("resumed usage: %+v", m)
	}
	if _, ok := p.reserveQuota(rule, true, 1, now.Add(time.Hour)); ok {
		t.Fatal("rebinding minted volume")
	}
	// Renew while the last bearer is removed. Preserve cumulative usage, and
	// do not start the new grant's time allowance until traffic resumes.
	s.DedicatedBearers = nil
	s.Revision++
	p.reconcileQuotas(s, now)
	s.QuotaURRs[0].Generation++
	s.Revision++
	p.reconcileQuotas(s, now)
	now = now.Add(2 * time.Hour)
	s.DedicatedBearers = []rules.Bearer{dedicated}
	s.Revision++
	p.reconcileQuotas(s, now)
	now = now.Add(time.Hour)
	if m := p.quotaSnapshot(s.UPSEID, now)[0]; m.QuotaDuration != 6*time.Second || m.QuotaEvents != 0 || m.QuotaGeneration != 2 {
		t.Fatalf("inactive renewal: %+v", m)
	}
	rule.Revision = s.Revision
	r, ok = p.reserveQuota(rule, true, 10, now)
	if !ok {
		t.Fatal("fresh grant failed to resume")
	}
	r.finish(true, now)
	m = p.quotaSnapshot(s.UPSEID, now.Add(time.Hour))[0]
	if m.QuotaDuration != 16*time.Second || m.UplinkBytes+m.DownlinkBytes != 80 || m.QuotaEvents != pfcp.UsageReportTriggerTimeThreshold|pfcp.UsageReportTriggerTimeQuota {
		t.Fatalf("renewal failed to cap duration: %+v", m)
	}
}
