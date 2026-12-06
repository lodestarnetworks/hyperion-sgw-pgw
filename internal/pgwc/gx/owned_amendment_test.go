package gx

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestAsyncQoSOwnerKeepsSourceOperationAndContinuation(t *testing.T) {
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.2:3868", AsyncRuleReports: true}
	const id = "pgw.test;00000000000000000000000000000023"
	path := filepath.Join(t.TempDir(), "policy")
	ctl, handle := ruleFixture()
	ctl.current.GxSessionID = id
	full := mediaRAR(id, "10.46.0.2", "10.1.66.3", 128000, false)
	if handle(context.Background(), id, full) != diam.Success {
		t.Fatal("initial rule failed")
	}
	installed := ctl.current.DedicatedBearers[7]
	installed.PGWUser = session.FTEID{IP: netip.MustParseAddr("127.0.0.4"), TEID: 227}
	ctl.current.DedicatedBearers[7] = installed
	ctl.current.Revision = 5
	lookup := func(string) (session.Session, bool) { return ctl.current, true }
	p, err := Open(cfg, path, 1<<20, 16, []byte("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if p != nil {
			p.Close()
		}
	}()
	if err := p.write(binding{ID: id, APN: "ims"}); err != nil {
		t.Fatal(err)
	}
	p.validate = inspectRule(ctl, lookup, validateQueuedRule)
	p.lookup = lookup
	changed := mediaRAR(id, "10.46.0.2", "10.1.66.3", 64000, false)
	qos := singleAVP(children(children(changed.AVP, avp.ChargingRuleInstall), avp.ChargingRuleDefinition), avp.QoSInformation, vendor)
	sparse := diam.NewRequest(diam.ReAuth, application, nil)
	sparse.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	sparse.AddAVP(policyGroup(avp.ChargingRuleInstall, policyGroup(avp.ChargingRuleDefinition, named("rx-bedcafe-1"), qos)))
	batch := *sparse
	batch.AVP = append(append([]*diam.AVP{}, sparse.AVP...), policyGroup(avp.ChargingRuleRemove, named("other-name")))
	if code, release := p.queueRAR(id, &batch); code != diam.InvalidAVPValue || release != nil || p.bindings[id].Work != nil {
		t.Fatal("mixed batch was queued")
	}
	code, release := p.queueRAR(id, sparse)
	if code != diam.Success || release == nil {
		t.Fatalf("sparse not queued: %d", code)
	}
	release()
	_, raw, _ := splitRuleRequest(sparse)
	b := p.bindings[id]
	if b.owner == nil || b.owner.Revision != 5 || b.owner.Session != ctl.current.ID || b.owner.Tunnel != installed.PGWUser || !bytes.Equal(b.Work.Operation, raw[0].Operation) {
		t.Fatal("lost original request or retained owner")
	}
	originalEnd := b.Work.End
	for _, repeat := range []bool{false, true} {
		if repeat {
			if err := p.compact(); err != nil {
				t.Fatal(err)
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			p, err = Open(cfg, path, 1<<20, 16, []byte("test"), []session.Session{ctl.current})
			if err != nil {
				t.Fatal(err)
			}
		}
		b = p.bindings[id]
		encoded, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		var outer map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &outer); err != nil || len(outer) != 1 || outer["owned_qos_amendment"] == nil {
			t.Fatal("pending conditional operation exposed a predecessor-readable binding")
		}
		if b.owner == nil || b.owner.EBI != 7 || b.duplicate(originalEnd, requestDigest(raw), time.Now().Unix()) != diam.Success {
			t.Fatal("restart forgot original owner or RAA")
		}
		_, other, _ := splitRuleRequest(changed)
		if b.duplicate(originalEnd, requestDigest(other), time.Now().Unix()) != diam.InvalidAVPValue {
			t.Fatal("complete but different RAR matched sparse request")
		}
	}
}
