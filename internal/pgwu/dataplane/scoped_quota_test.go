package dataplane

import (
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

func TestUnmodifiedQuotaKeepsSpendAndClockAcrossAnotherGrant(t *testing.T) {
	p := newPolicyEngine(time.Second)
	start := time.Unix(1_700_000_000, 0)
	s := fastPathTestSession(true, 1_000)
	s.QuotaURRID = 91
	s.DedicatedBearers = []rules.Bearer{{QuotaURRID: 90}}
	s.QuotaURRs = []rules.QuotaURR{
		{URRID: 90, Generation: 1, HasVolumeQuota: true, VolumeQuota: 100},
		{URRID: 91, Generation: 1, HasVolumeQuota: true, VolumeQuota: 200, HasTimeQuota: true, TimeQuota: 10},
	}
	p.reconcileQuotas(s, start)
	other := defaultPacketRule(s)
	other.QuotaURRID = s.QuotaURRID
	forward := func(size int, at time.Time) bool {
		r, ok := p.reserveQuota(other, true, size, at)
		if ok {
			r.finish(true, at)
		}
		return ok
	}
	if !forward(130, start) {
		t.Fatal("initial 200-byte grant failed to forward 130 bytes")
	}
	s.Revision++
	s.QuotaURRs[0].Generation++
	p.reconcileQuotas(s, start.Add(5*time.Second))
	other.Revision = s.Revision
	if !forward(69, start.Add(9*time.Second)) {
		t.Fatal("unmodified grant lost its remaining allowance")
	}
	if forward(1, start.Add(10*time.Second)) {
		t.Fatal("another rating group's renewal restarted the unmodified timer")
	}
	// Repeat with a volume-only group to check its exact remaining byte.
	s.QuotaURRs[1].Generation++
	s.QuotaURRs[1].HasTimeQuota = false
	s.Revision++
	p.reconcileQuotas(s, start)
	other.Revision = s.Revision
	if !forward(130, start) {
		t.Fatal("volume-only grant failed")
	}
	s.QuotaURRs[0].Generation++
	s.Revision++
	p.reconcileQuotas(s, start)
	other.Revision = s.Revision
	if !forward(70, start) || forward(1, start) {
		t.Fatal("another rating group's renewal changed the remaining 70 bytes")
	}
}
