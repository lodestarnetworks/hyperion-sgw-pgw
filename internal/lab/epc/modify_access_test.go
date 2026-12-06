package epc

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pg "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	sg "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	ss "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	sr "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Reuse the same real four-role UE and packet endpoints as inter-SGW QA.
// Here the old SGW stays the serving node for both PDNs and all three bearers.
func TestModifyAccessBearersDualPDN(t *testing.T) { runSGWTransfer(t, true, false, true) }

func accessCases(t *testing.T, ctx context.Context, mme *gt.Endpoint, g, disabled *sg.Gateway, pgw *pg.Gateway, control gtpv2.FTEID, enb netip.Addr, worker *sr.Store, wire bool) {
	t.Helper()
	exchange := func(peer *sg.Gateway, r gtpv2.Message) gtpv2.Message {
		t.Helper()
		op, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		resp, err := mme.Do(op, peer.S11Addr(), r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	request := func(typ uint8, ies ...gtpv2.IE) gtpv2.Message {
		return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: typ, HasTEID: true, TEID: control.TEID}, IEs: ies}
	}
	reply := func(r gtpv2.Message, cause uint8) gtpv2.Message {
		t.Helper()
		resp := exchange(g, r)
		ie, _ := resp.Find(gtpv2.IECause, 0)
		got, e := ie.Cause()
		if resp.Header.MessageType != r.Header.MessageType+1 || !resp.Header.HasTEID || resp.Header.TEID != 100 || e != nil || got.Value != cause {
			t.Fatalf("message %d reply type %d cause %d, want %d", r.Header.MessageType, resp.Header.MessageType, got.Value, cause)
		}
		return resp
	}
	echo := func(peer *sg.Gateway, advertise bool) gtpv2.Message {
		r := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(0)}}
		if advertise {
			r.IEs = append(r.IEs, gtpv2.IE{Type: gtpv2.IENodeFeatures, Value: []byte{gtpv2.NodeFeatureMABR}})
		}
		return exchange(peer, r)
	}
	group := func(ebi uint8, bind bool) gtpv2.IE {
		e, _ := gtpv2.NewEBIIE(ebi, 0)
		children := []gtpv2.IE{e}
		if bind {
			tunnel, err := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 1100 + uint32(ebi), IPv4: enb})
			if err != nil {
				t.Fatal(err)
			}
			children = append(children, tunnel)
		}
		out, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	full := request(gtpv2.MessageModifyAccessBearersRequest, group(7, true), group(6, true), group(5, true), gtpv2.IE{Type: gtpv2.IEDelayValue, Value: []byte{2}})
	release := request(gtpv2.MessageReleaseAccessBearersRequest)
	reply(release, gtpv2.CauseRequestAccepted)
	modifies := pgw.Counters().ModifyRequests
	if _, ok := echo(disabled, true).Find(gtpv2.IENodeFeatures, 0); ok {
		t.Fatal("disabled node advertised MABR")
	}
	if ie, ok := echo(g, false).Find(gtpv2.IENodeFeatures, 0); !ok || len(ie.Value) != 1 || ie.Value[0] != gtpv2.NodeFeatureMABR {
		t.Fatal("negotiating SGW did not advertise its S11 feature")
	}
	reply(full, gtpv2.CauseServiceNotSupported)
	// Legacy MME resumes each PDN with the ordinary procedures.
	reply(request(gtpv2.MessageModifyBearerRequest, group(5, true), group(6, true)), gtpv2.CauseRequestAccepted)
	reply(request(gtpv2.MessageModifyBearerRequest, group(7, true)), gtpv2.CauseRequestAccepted)
	reply(release, gtpv2.CauseRequestAccepted)
	echo(g, true)
	beforeFallback := worker.Snapshot()
	changed := full.Clone()
	changed.IEs = append(changed.IEs, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}})
	reply(changed, gtpv2.CauseModificationsNotLimitedToS1U)
	reply(request(gtpv2.MessageModifyAccessBearersRequest, group(5, true), group(6, true)), gtpv2.CauseModificationsNotLimitedToS1U)
	remove := group(6, false)
	remove.Instance = 1
	marked := reply(request(gtpv2.MessageModifyAccessBearersRequest, group(5, true), group(7, true), remove), gtpv2.CauseModificationsNotLimitedToS1U)
	if _, ok := marked.Find(gtpv2.IEBearerContext, 1); !ok {
		t.Fatal("missing marked-for-removal reply group")
	}
	for _, pdn := range g.Sessions() {
		for _, b := range pdn.Bearers {
			if b.State != ss.BearerIdle || b.ENBUser.TEID != 0 {
				t.Fatal("fallback changed a bearer before rejection")
			}
		}
	}
	if len(beforeFallback) != len(worker.Snapshot()) {
		t.Fatal("fallback changed worker session count")
	}
	for _, prior := range beforeFallback {
		current, ok := worker.FindByUPSEID(prior.UPSEID)
		if !ok || !reflect.DeepEqual(prior, current) {
			t.Fatal("fallback mutated worker rules before returning cause 111")
		}
	}
	response := reply(full, gtpv2.CauseRequestAccepted)
	groups := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) != 3 {
		t.Fatal("incomplete 212 response")
	}
	for _, out := range groups {
		cs, err := out.Children()
		if err != nil {
			t.Fatal(err)
		}
		e, _ := gtpv2.FindIE(cs, gtpv2.IEEBI, 0)
		id, err := e.EBI()
		if err != nil {
			t.Fatal(err)
		}
		i, ok := gtpv2.FindIE(cs, gtpv2.IEFTEID, 0)
		f, err := i.FTEID()
		found := false
		for _, pdn := range g.Sessions() {
			if b, exists := pdn.Bearers[id]; exists {
				found = ok && err == nil && f.InterfaceType == gtpv2.InterfaceS1USGWGTPU && f.TEID == b.SGWUAccess.TEID && f.IPv4 == b.SGWUAccess.IP
			}
		}
		if !found {
			t.Fatal("212 returned wrong allocated SGW access tunnel")
		}
	}
	if wire {
		// IE92 on accepted idle-to-active 211 grants the MME-wide delay.
		// A real Sxa update after the next access release programs the worker's two PDN BARs.
		reply(release, gtpv2.CauseRequestAccepted)
		for _, pdn := range worker.Snapshot() {
			found := false
			for _, bar := range pdn.BARs {
				if bar.DownlinkNotificationDelay == 100*time.Millisecond {
					found = true
				}
			}
			if !found {
				t.Fatal("211 IE92 did not reach the real SGW-U BAR for both PDNs")
			}
		}
		reply(full, gtpv2.CauseRequestAccepted)
	}
	// EBI alone clears just that eNodeB tunnel on a TAU. Both PDNs remain.
	reply(request(gtpv2.MessageModifyAccessBearersRequest, group(5, true), group(6, false), group(7, true)), gtpv2.CauseRequestAccepted)
	for _, pdn := range g.Sessions() {
		for id, b := range pdn.Bearers {
			if (id == 6) != (b.ENBUser.TEID == 0 && b.State == ss.BearerIdle) {
				t.Fatal("EBI-only TAU acted on wrong bearer")
			}
		}
	}
	echo(g, false)
	reply(full, gtpv2.CauseServiceNotSupported)
	echo(g, true)
	reply(full, gtpv2.CauseRequestAccepted)
	if pgw.Counters().ModifyRequests != modifies || len(pgw.Sessions()) != 2 || len(worker.Snapshot()) != 2 {
		t.Fatal("S1-only changes reached S5 or changed a PDN count")
	}
	t.Log("capability advertisement and withdrawal, legacy per-PDN service, cause 111 preflight, EBI-only TAU clear, three 212 bearer tunnels and zero S5 Modify transactions")
}
