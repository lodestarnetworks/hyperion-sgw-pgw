package gateway_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Inject a lost result only after the real SGW-U has committed a QER over Sxa.
type groupedUpdatePlane struct {
	*pfcpclient.Client
	loseVoiceResult atomic.Bool
	voiceCalls      atomic.Uint32
}

func (p *groupedUpdatePlane) UpdateBearerQoS(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs, qci, arp uint8, capable, vulnerable bool, ul, dl uint64, gbr ...pfcpclient.Bitrate) error {
	if qci == 1 {
		p.voiceCalls.Add(1)
	}
	err := p.Client.UpdateBearerQoS(ctx, s, rules, qci, arp, capable, vulnerable, ul, dl, gbr...)
	if err == nil && qci == 1 && p.loseVoiceResult.Swap(false) {
		return context.DeadlineExceeded
	}
	return err
}

func (m *fakeMME) replyGroupedUpdate(request gtpv2.Message, groups []gtpv2.IE) (*gtpv2.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groupedReceived = append(m.groupedReceived, request.Clone())
	if m.groupedMissing {
		return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerResponse}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseContextNotFound, 0)}}, nil
	}
	results := []gtpv2.IE{}
	overall := gtpv2.CauseRequestAccepted
	for i := len(groups) - 1; i >= 0; i-- { // Independently assigned response ordering.
		children, err := groups[i].Children()
		if err != nil {
			return nil, err
		}
		id, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		if !ok {
			return nil, fmt.Errorf("missing EBI")
		}
		ebi, err := id.EBI()
		if err != nil {
			return nil, err
		}
		cause := gtpv2.CauseRequestAccepted
		if ebi == m.groupedDeny {
			cause, overall = 88, gtpv2.CauseRequestAcceptedPartially // UE refuses.
		}
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, gtpv2.NewCauseIE(cause, 0))
		results = append(results, group)
	}
	return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerResponse, TEID: m.sgwControlTEID}, IEs: append(results, gtpv2.NewCauseIE(overall, 0))}, nil
}

func groupedUpdateWALPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "sgwc.wal")
}

func exerciseGroupedUpdates(t *testing.T, ctx context.Context, sgw *gateway.Gateway, pgw *gtptransport.Endpoint, mme *fakeMME, worker *rules.Store, plane *groupedUpdatePlane, walPath string, s5, mmeTEID uint32, ambr gtpv2.IE) {
	t.Helper()
	group := func(ebi, qci, arp uint8, rate uint64) gtpv2.IE {
		id, _ := gtpv2.NewEBIIE(ebi, 0)
		qos, err := gtpv2.NewBearerQoSIEWithBitrates(0, qci, arp, rate, rate, rate/2, rate/2)
		if err != nil {
			t.Fatal(err)
		}
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, qos)
		return group
	}
	initial := sgw.Sessions()
	var internetBefore session.Bearer
	for _, pdn := range initial {
		if pdn.APN == "internet" {
			internetBefore = pdn.Bearers[5]
		}
	}
	if internetBefore.EBI != 5 {
		t.Fatal("missing internet control")
	}
	for i, tc := range []struct {
		defaultARP, voiceARP, deny           uint8
		includeInternet, workerLoss, tftOnly bool
	}{
		{defaultARP: 3, voiceARP: 4},
		{defaultARP: 2, voiceARP: 1, deny: 7},
		{defaultARP: 4, voiceARP: 3, includeInternet: true},
		{defaultARP: 2, voiceARP: 5, workerLoss: true},
		{defaultARP: 2, voiceARP: 5},
		{defaultARP: 3, voiceARP: 5, tftOnly: true},
	} {
		voiceCallsBefore := plane.voiceCalls.Load()
		voiceGroup := group(7, 1, tc.voiceARP, 64000)
		if tc.tftOnly {
			id, _ := gtpv2.NewEBIIE(7, 0)
			tft := gtpv2.IE{Type: gtpv2.IEBearerTFT, Value: []byte{0x81, 0x31, 0x10, 2, 0x30, 0x11}}
			voiceGroup, _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, tft)
		}
		request := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageUpdateBearerRequest, HasTEID: true, TEID: s5}, IEs: []gtpv2.IE{ambr, group(6, 5, tc.defaultARP, 0), voiceGroup}}
		if tc.includeInternet {
			request.IEs = append(request.IEs, group(5, 9, 1, 0))
		}
		mme.mu.Lock()
		mme.groupedDeny = tc.deny
		plane.loseVoiceResult.Store(tc.workerLoss)
		mme.mu.Unlock()
		op, cancel := context.WithTimeout(ctx, 2*time.Second)
		seq, err := pgw.ReserveSequence(sgw.S5Addr(), 0)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		reply, err := pgw.DoReserved(op, sgw.S5Addr(), request, seq)
		if err == nil {
			duplicate, replayErr := pgw.DoReserved(op, sgw.S5Addr(), request, seq)
			if replayErr != nil || !reflect.DeepEqual(duplicate, reply) {
				t.Errorf("S5 duplicate changed its outcome: %v", replayErr)
			}
		}
		pgw.ReleaseSequence(sgw.S5Addr(), seq)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		topIE, _ := reply.Find(gtpv2.IECause, 0)
		top, err := topIE.Cause()
		want := gtpv2.CauseRequestAccepted
		if tc.deny != 0 || tc.includeInternet || tc.workerLoss {
			want = gtpv2.CauseRequestAcceptedPartially
		}
		if err != nil || top.Value != want {
			t.Fatalf("grouped update %d returned %d, want %d", i+1, top.Value, want)
		}
		mme.mu.Lock()
		calls := len(mme.groupedReceived)
		var received gtpv2.Message
		if calls > 0 {
			received = mme.groupedReceived[calls-1]
		}
		mme.mu.Unlock()
		sent := gtpv2.FindAllIEs(received.IEs, gtpv2.IEBearerContext, 0)
		receivedAMBR, _ := received.Find(gtpv2.IEAMBR, 0)
		if calls != i+1 || len(sent) != 2 || !bytes.Equal(sent[0].Value, request.IEs[1].Value) || !bytes.Equal(sent[1].Value, request.IEs[2].Value) || !bytes.Equal(receivedAMBR.Value, ambr.Value) || received.Header.TEID != mmeTEID {
			t.Fatal("S11 grouped context, ownership, count or AMBR changed")
		}
		var wantVoiceCalls uint32 = 1
		switch {
		case tc.deny != 0 || tc.tftOnly:
			wantVoiceCalls = 0
		case tc.workerLoss:
			wantVoiceCalls = 2
		}
		if got := plane.voiceCalls.Load() - voiceCallsBefore; got != wantVoiceCalls {
			t.Fatalf("voice QER applied %d times, want %d", got, wantVoiceCalls)
		}
		wanted := map[uint8]uint8{6: 16, 7: 16}
		if tc.deny != 0 {
			wanted[tc.deny] = 88
		}
		if tc.workerLoss {
			wanted[7] = gtpv2.CauseSystemFailure
		}
		if tc.includeInternet {
			wanted[5] = gtpv2.CauseContextNotFound
		}
		for _, g := range gtpv2.FindAllIEs(reply.IEs, gtpv2.IEBearerContext, 0) {
			c, _ := g.Children()
			id, _ := gtpv2.FindIE(c, gtpv2.IEEBI, 0)
			e, _ := id.EBI()
			res, _ := gtpv2.FindIE(c, gtpv2.IECause, 0)
			cause, err := res.Cause()
			if err != nil || wanted[e] != cause.Value {
				t.Fatalf("wrong grouped cause %d for EBI %d", cause.Value, e)
			}
			delete(wanted, e)
		}
		if len(wanted) != 0 {
			t.Fatal("missing S5 bearer results")
		}
		// Replay exactly the records flushed by this completed transaction.
		// Copy at a quiescent boundary to give the reader its own lock/inode.
		raw, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatal(err)
		}
		copied := groupedUpdateWALPath(t)
		if err := os.WriteFile(copied, raw, 0600); err != nil {
			t.Fatal(err)
		}
		reader, recovered, err := session.OpenWAL(copied, 8<<20, []byte("grouped-update-test"), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		byID := make(map[uint64]session.Session)
		for _, s := range recovered {
			byID[s.ID] = s
		}
		if len(byID) != 2 {
			t.Fatal("expected both PDNs after WAL replay")
		}
		for _, s := range sgw.Sessions() {
			if !reflect.DeepEqual(s.Bearers, byID[s.ID].Bearers) || s.Revision != byID[s.ID].Revision {
				t.Fatal("wrong durable bearer result")
			}
			for e, b := range s.Bearers {
				q, found := worker.LookupPacket(rules.SourceAccess, b.SGWUAccess.TEID)
				if !found || b.ARP != q.QER.ARP || b.QCI != q.QER.QCI || b.UplinkMBR != q.QER.MaxUplinkBitsPerSecond {
					t.Fatalf("EBI %d differs at SGW-C and SGW-U", e)
				}
				switch e {
				case 5:
					if b != internetBefore {
						t.Fatal("S5 request modified the other PDN")
					}
				case 6:
					if b.ARP != tc.defaultARP || b.QCI != 5 {
						t.Fatal("wrong IMS default result")
					}
				case 7:
					expected := tc.voiceARP
					if tc.deny == 7 {
						expected = 4
					}
					if tc.workerLoss {
						expected = 3
					}
					if b.ARP != expected || b.QCI != 1 || b.UplinkMBR != 64000 || b.UplinkGBR != 32000 {
						t.Fatal("wrong IMS voice result")
					}
				}
			}
		}
	}
	mme.mu.Lock()
	mme.groupedMissing = true
	mme.mu.Unlock()
	before := sgw.Sessions()
	op, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rejected, err := pgw.Do(op, sgw.S5Addr(), gtpv2.Message{
		Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageUpdateBearerRequest, HasTEID: true, TEID: s5},
		IEs:    []gtpv2.IE{ambr, group(6, 5, 1, 0), group(7, 1, 1, 32000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := rejected.Find(gtpv2.IECause, 0)
	value, err := c.Cause()
	if err != nil || value.Value != gtpv2.CauseContextNotFound || rejected.Header.TEID == 0 {
		t.Fatal("lost MME S11 tunnel rejection was not relayed to its PGW")
	}
	after := sgw.Sessions()
	for _, old := range before {
		for _, next := range after {
			if next.ID == old.ID && next.Revision != old.Revision {
				t.Fatal("MME whole-PDN rejection changed local state")
			}
		}
	}

}
