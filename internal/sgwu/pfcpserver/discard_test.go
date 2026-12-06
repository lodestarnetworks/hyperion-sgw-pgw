package pfcpserver

import (
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

type discardObserver struct {
	recordingObserver
	discarded chan uint64
}

func (o *discardObserver) DropBufferedPackets(id uint64) { o.discarded <- id }

func TestDROBUOverPFCPPreservesIdleFARAndSession(t *testing.T) {
	lab := newReplayLab(t, 1)
	o := &discardObserver{discarded: make(chan uint64, 2)}
	lab.server.SetSessionObserver(o)
	h := lab.sessions[0]
	stored, ok := lab.store.FindByCPSEID(h.PFCPControlSEID)
	if !ok {
		t.Fatal("fixture missing session")
	}
	s := pfcpclient.Session{CPSEID: stored.CPSEID, UPSEID: stored.UPSEID, BARID: h.Bearers[5].QCI}
	if err := lab.client.DeactivateBearer(lab.ctx, &s, pfcpclient.DefaultRuleIDs); err != nil {
		t.Fatal(err)
	}
	if err := lab.client.DropBufferedPackets(lab.ctx, s); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-o.discarded:
		if id != s.UPSEID {
			t.Fatalf("discarded %d", id)
		}
	case <-time.After(time.Second):
		t.Fatal("discard not delivered")
	}
	after, ok := lab.store.FindByUPSEID(s.UPSEID)
	if !ok || after.FARs[pfcpclient.DefaultRuleIDs.DownlinkFAR].ApplyAction&rules.ActionBuffer == 0 {
		t.Fatal("idle buffering rules changed during purge")
	}
}
