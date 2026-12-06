package dataplane

import (
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// kernelMeters is a fast path whose meters are read per session, or only as a
// whole when perSession is false.
type kernelMeters struct {
	meters     []UsageMeasurement
	perSession bool
	fullReads  int
}

func (*kernelMeters) Mode() string               { return "meters-test" }
func (*kernelMeters) Counters() FastPathCounters { return FastPathCounters{} }
func (k *kernelMeters) Usage() []UsageMeasurement {
	k.fullReads++
	return k.meters
}
func (*kernelMeters) SessionChanged(uint64) {}
func (*kernelMeters) SessionDeleted(uint64) {}
func (*kernelMeters) Close() error          { return nil }

type perSessionMeters struct{ *kernelMeters }

func (p perSessionMeters) SessionUsage(upSEID uint64) []UsageMeasurement {
	var out []UsageMeasurement
	for _, meter := range p.meters {
		if meter.UPSEID == upSEID {
			out = append(out, meter)
		}
	}
	return out
}

// TS 29.244 clause 7.5.4.10 and 7.5.7.2: the usage of one session, for a Query
// URR or a Session Deletion Response, adds its portable and kernel meters and
// leaves every other session out.
func TestSessionUsageMeasuresOneSession(t *testing.T) {
	engine := newPolicyEngine(time.Second)
	now := time.Now()
	urr := rules.URR{ID: 1, MeasureVolume: true}
	engine.recordUsage(rules.PacketRule{UPSEID: 2, URRs: []rules.URR{urr}}, rules.SourceAccess, 100, now)
	engine.recordUsage(rules.PacketRule{UPSEID: 2, URRs: []rules.URR{urr}}, rules.SourceCore, 40, now.Add(time.Second))
	engine.recordUsage(rules.PacketRule{UPSEID: 3, URRs: []rules.URR{urr}}, rules.SourceAccess, 999, now)
	meters := &kernelMeters{meters: []UsageMeasurement{
		{UPSEID: 2, URRID: 1, UplinkPackets: 1, UplinkBytes: 1000},
		{UPSEID: 3, URRID: 1, DownlinkPackets: 1, DownlinkBytes: 7},
	}}
	forwarder := &Forwarder{policy: engine, fastPath: perSessionMeters{meters}}
	got := forwarder.SessionUsage(2)
	if len(got) != 1 || got[0].UPSEID != 2 || got[0].UplinkBytes != 1100 || got[0].DownlinkBytes != 40 ||
		got[0].UplinkPackets != 2 || got[0].DownlinkPackets != 1 || !got[0].LastPacket.Equal(now.Add(time.Second)) {
		t.Fatalf("session 2 usage %+v", got)
	}
	if meters.fullReads != 0 {
		t.Fatal("a per-session fast path was read whole")
	}

	// A fast path without the per-session lookup is read whole and filtered.
	forwarder.fastPath = meters
	got = forwarder.SessionUsage(3)
	if len(got) != 1 || got[0].UplinkBytes != 999 || got[0].DownlinkBytes != 7 || meters.fullReads != 1 {
		t.Fatalf("session 3 usage %+v", got)
	}
	forwarder.fastPath = nil
	if got := forwarder.SessionUsage(4); len(got) != 0 {
		t.Fatalf("unknown session usage %+v", got)
	}
}
