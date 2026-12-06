package gx

import (
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestUnconditionalAPNRateScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []*diam.AVP
		want   gateway.APNRate
	}{
		{"UL only", []*diam.AVP{qosValue(1041, 64000)}, gateway.APNRate{Uplink: 64000}},
		{"DL only", []*diam.AVP{qosValue(1040, 128000)}, gateway.APNRate{Downlink: 128000}},
		{"extended UL", appendRate(nil, 1041, 2849, 6000000000), gateway.APNRate{Uplink: 6000000000}},
		{"zero", []*diam.AVP{qosValue(1040, 0)}, gateway.APNRate{}},
		{"not whole kbit", []*diam.AVP{qosValue(1040, 12001)}, gateway.APNRate{}},
		{"duplicate", []*diam.AVP{qosValue(1040, 64000), qosValue(1040, 64000)}, gateway.APNRate{}},
		{"partial extension", []*diam.AVP{qosValue(2848, 6000000)}, gateway.APNRate{}},
		{"unrelated bearer QoS", []*diam.AVP{qosValue(1041, 64000), qosValue(avp.QoSClassIdentifier, 9)}, gateway.APNRate{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := diam.NewRequest(diam.ReAuth, application, nil)
			m.AddAVP(policyGroup(avp.QoSInformation, tc.fields...))
			got, code := parseRate(m, false)
			if tc.want == (gateway.APNRate{}) {
				if code == diam.Success {
					t.Fatal("unexpected grant")
				}
			} else if got != tc.want || code != diam.Success {
				t.Fatal(got, code)
			}
		})
	}
}

func TestRateCrashBeforeAccessResultAndFailureReport(t *testing.T) {
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.1:3868", AsyncRuleReports: true, UpdateAPNAMBR: true}
	dir := t.TempDir()
	const id = "pgw.test;77777777777777777777777777777777"
	live := session.Session{ID: 4, GxSessionID: id, APN: "internet", State: session.StateActive, APNAMBRUplinkBPS: 64000, APNAMBRDownlinkBPS: 128000}
	open := func(active ...session.Session) *Peer {
		t.Helper()
		p, e := Open(cfg, dir+"/gx", 1<<20, 8, []byte("ambr"), active)
		if e != nil {
			t.Fatal(e)
		}
		p.lookup = func(key string) (session.Session, bool) { return live, key == id }
		return p
	}
	closePeer := func(p *Peer) {
		t.Helper()
		if e := p.Close(); e != nil {
			t.Fatal(e)
		}
	}
	p := open()
	if e := p.write(binding{ID: id, APN: live.APN}); e != nil {
		t.Fatal(e)
	}
	m := diam.NewRequest(diam.ReAuth, application, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	m.AddAVP(policyGroup(avp.QoSInformation, qosValue(1040, 256000)))
	p.jobs[id] = true
	if code, _ := p.queueRate(id, m); code != diam.TooBusy {
		t.Fatal("concurrent single/batch was not fenced")
	}
	delete(p.jobs, id)
	code, ack := p.queueRate(id, m)
	if code != diam.Success || ack == nil {
		t.Fatal(code)
	}
	if rc, another := p.queueRate(id, m); rc != diam.Success || another != nil {
		t.Fatal("duplicate admission")
	}
	p.setRate = func(context.Context, uint64, string, gateway.APNRate, bool) gateway.APNRateResult {
		return gateway.APNRateRetry
	}
	if p.processRate(context.Background(), p.bindings[id]) || !p.bindings[id].Rate.Attempted {
		t.Fatal("lost the uncertain first attempt")
	}
	closePeer(p)
	off := cfg
	off.UpdateAPNAMBR = false
	if wrong, e := Open(off, dir+"/gx", 1<<20, 8, []byte("ambr"), []session.Session{live}); e == nil {
		wrong.Close()
		t.Fatal("disabled pending rate")
	}
	p = open(live)
	if r, ok := p.ReplayAPNRate(id); !ok || r != (gateway.APNRate{Uplink: 64000, Downlink: 256000}) {
		t.Fatal("worker replay lost desired aggregate")
	}
	var calls int
	p.setRate = func(_ context.Context, n uint64, key string, r gateway.APNRate, access bool) gateway.APNRateResult {
		calls++
		if n != live.ID || key != id || !access {
			t.Fatal("wrong recovered owner or missing S5")
		}
		if calls == 1 {
			return gateway.APNRateAccessDenied
		}
		if r != gateway.SessionAPNRate(live) {
			t.Fatal("wrong compensation rate")
		}
		return gateway.APNRateUncertain
	}
	if p.processRate(context.Background(), p.bindings[id]) || p.bindings[id].Rate.Stage != rateRestoreBoth || p.bindings[id].Number != 0 {
		t.Fatal("reported an unconfirmed compensation")
	}
	closePeer(p)
	p = open(live)
	if r, ok := p.ReplayAPNRate(id); !ok || r != gateway.SessionAPNRate(live) {
		t.Fatal("worker replay reapplied rejected aggregate")
	}
	p.setRate = func(_ context.Context, _ uint64, _ string, r gateway.APNRate, access bool) gateway.APNRateResult {
		if !access || r != gateway.SessionAPNRate(live) {
			t.Fatal("missing access compensation")
		}
		return gateway.APNRateApplied
	}
	if p.processRate(context.Background(), p.bindings[id]) || p.bindings[id].Rate.Stage != rateReport || !p.bindings[id].Rate.ReportSent || p.bindings[id].Number != 1 {
		t.Fatal("failed CCR-U not retained")
	}
	end := p.bindings[id].Rate.ReportEnd
	closePeer(p)
	p = open(live)
	if p.bindings[id].Rate.ReportEnd != end || p.bindings[id].Number != 1 {
		t.Fatal("lost CCR-U identity")
	}
	closePeer(p)
}
