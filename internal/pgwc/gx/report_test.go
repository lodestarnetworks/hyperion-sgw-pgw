package gx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type creditReceived struct {
	conn diam.Conn
	msg  *diam.Message
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(8 * time.Second):
		t.Fatal("PCRF exchange timed out")
		var zero T
		return zero
	}
}
func answerCredit(c creditReceived, cfg config.GxPeer) *diam.Message {
	m := c.msg
	a := m.Answer(diam.Success)
	for _, code := range []uint32{avp.SessionID, avp.CCRequestType, avp.CCRequestNumber} {
		a.AddAVP(singleAVP(m.AVP, code, 0))
	}
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
	return a
}

func TestPCRFAsyncRuleReportsSurviveRestart(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String(), AsyncRuleReports: true}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "test PCRF"})
	credits := make(chan creditReceived, 16)
	answers := make(chan *diam.Message, 16)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { credits <- creditReceived{c, m} }))
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { answers <- m }))
	go diam.Serve(l, server)
	path := filepath.Join(t.TempDir(), "peer")
	identity := []byte("fixture")
	control, _ := ruleFixture()
	var mu sync.Mutex
	lookup := func(id string) (session.Session, bool) {
		mu.Lock()
		defer mu.Unlock()
		s := control.current
		s.DedicatedBearers = maps.Clone(s.DedicatedBearers)
		return s, s.GxSessionID == id
	}
	gate := make(chan bool)
	apply := newRuleHandler(control, func(id string) (session.Session, bool) { return control.current, control.current.GxSessionID == id })
	open := func(active []session.Session) (*Peer, func()) {
		p, err := Open(cfg, path, 1<<20, 16, identity, active)
		if err != nil {
			t.Fatal(err)
		}
		p.validate = inspectRule(control, lookup, validateQueuedRule)
		p.lookup = lookup
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- p.Run(ctx, func(ctx context.Context, id string, m *diam.Message) uint32 {
				select {
				case success := <-gate:
					mu.Lock()
					defer mu.Unlock()
					control.reject = !success
					return apply(ctx, id, m)
				case <-ctx.Done():
					return diam.UnableToComply
				}
			})
		}()
		deadline := time.Now().Add(4 * time.Second)
		for !p.Ready() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !p.Ready() {
			cancel()
			<-done
			t.Fatal("PCRF unavailable")
		}
		return p, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if err := p.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	p, stop := open(nil)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	readyGrant := make(chan gateway.PolicyGrant, 1)
	go func() {
		g, e := p.Authorize(ctx, gateway.PolicyRequest{IMSI: "001010000000001", APN: "ims", IPv4: netip.MustParseAddr("10.46.0.2"), QoS: gateway.PolicyQoS{QCI: 5, ARP: 1}})
		if e != nil {
			t.Error(e)
		}
		readyGrant <- g
	}()
	initial := receive(t, credits)
	a := answerCredit(initial, cfg)
	a.AddAVP(policyGroup(1049, qosValue(1028, 5), policyGroup(1034, qosValue(1046, 1), qosValue(1047, 1), qosValue(1048, 1))))
	a.AddAVP(policyGroup(1016, qosValue(1041, 128000), qosValue(1040, 128000)))
	if _, err = a.WriteTo(initial.conn); err != nil {
		t.Fatal(err)
	}
	id := receive(t, readyGrant).SessionID
	mu.Lock()
	control.current.GxSessionID = id
	mu.Unlock()
	rar := func(rate uint32, notify bool) *diam.Message {
		m := mediaRAR(id, "10.46.0.2", "10.1.66.3", rate, false)
		if notify {
			base := m
			m = diam.NewRequest(diam.ReAuth, application, nil)
			m.AddAVP(singleAVP(base.AVP, avp.SessionID, 0))
			definition := children(base.AVP, avp.ChargingRuleInstall)[0]
			m.AddAVP(policyGroup(avp.ChargingRuleInstall, definition, policyAVP(resourceAllocationNotification, datatype.Enumerated(0))))
		}
		m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost))
		m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm))
		m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
		return m
	}
	send := func(c diam.Conn, m *diam.Message, expect int64) {
		t.Helper()
		if _, err := m.WriteTo(c); err != nil {
			t.Fatal(err)
		}
		ans := receive(t, answers)
		if ans.Header.EndToEndID != m.Header.EndToEndID || uintValue(ans.AVP, avp.ResultCode, 0) != expect {
			t.Fatalf("unexpected RAA %v want %v", uintValue(ans.AVP, avp.ResultCode, 0), expect)
		}
	}
	checkReport := func(m *diam.Message, num, status, failure int64) {
		t.Helper()
		if string(singleValue(m.AVP, avp.SessionID, 0)) != id || uintValue(m.AVP, avp.CCRequestNumber, 0) != num || uintValue(m.AVP, avp.CCRequestType, 0) != creditUpdate {
			t.Fatal("unexpected update correlation")
		}
		raw := singleValue(m.AVP, chargingRuleReport, vendor)
		group, err := diam.DecodeGroupedFromBytes(raw, application, dict.Default)
		if err != nil || !bytes.Equal(singleValue(group.AVP, avp.ChargingRuleName, vendor), []byte("rx-bedcafe-1")) || uintValue(group.AVP, pccRuleStatus, vendor) != status || uintValue(group.AVP, ruleFailureCode, vendor) != failure {
			t.Fatalf("bad rule report: status=%d failure=%d err=%v", status, failure, err)
		}
	}
	malformed := rar(128000, false)
	malformed.AddAVP(policyGroup(avp.QoSInformation, qosValue(1041, 256000)))
	send(initial.conn, malformed, diam.AVPUnsupported)
	first := rar(128000, false)
	send(initial.conn, first, diam.Success) // The radio operation is still blocked.
	send(initial.conn, first, diam.Success) // A retransmission does not admit a second procedure.
	// Acknowledged work must survive a stop before the first bearer action.
	active, _ := lookup(id)
	stop()
	stop = nil
	p, stop = open([]session.Session{active})
	gate <- false
	failed := receive(t, credits)
	checkReport(failed.msg, 1, 1, 10)
	if uintValue(failed.msg.AVP, avp.EventTrigger, vendor) != -1 {
		t.Fatal("failure reported as success")
	}
	// Lose the CCA-U. An old binary must reject this journal even after compaction.
	p.mu.Lock()
	err = p.compact()
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	stop()
	stop = nil
	inspect := func(_ uint64, raw []byte) error {
		// These are the fields and identity check used by the prior release.
		var legacy struct {
			ID, APN string
			Delete  bool
		}
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return err
		}
		if !validID(cfg.OriginHost, legacy.ID) || legacy.APN == "" {
			return errors.New("legacy journal rejected record")
		}
		return nil
	}
	cfgJ := controlstate.Config{Path: path, Magic: "LSNPCEF1", Identity: identity, MaxBytes: 1 << 20, MaxRecordBytes: 2048}
	if old, err := controlstate.OpenReplay(cfgJ, inspect); err == nil {
		old.Close()
		t.Fatal("accepted active rule data on downgrade")
	}
	active, _ = lookup(id)
	cfg.AsyncRuleReports = false
	if disabled, e := Open(cfg, path, 1<<20, 16, identity, []session.Session{active}); e == nil {
		disabled.Close()
		t.Fatal("discarded active request numbering")
	}
	cfg.AsyncRuleReports = true
	p, stop = open([]session.Session{active})
	retry := receive(t, credits)
	checkReport(retry.msg, 1, 1, 10)
	if retry.msg.Header.EndToEndID != failed.msg.Header.EndToEndID || retry.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("lost CCR-U identity on restart")
	}
	if _, err := answerCredit(retry, cfg).WriteTo(retry.conn); err != nil {
		t.Fatal(err)
	}
	waitIdle := func() {
		t.Helper()
		until := time.Now().Add(2 * time.Second)
		for time.Now().Before(until) {
			p.mu.Lock()
			_, busy := p.jobs[id]
			p.mu.Unlock()
			if !busy {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("pending credit update")
	}
	waitIdle()
	send(retry.conn, rar(64000, true), diam.Success)
	gate <- true
	ok := receive(t, credits)
	checkReport(ok.msg, 2, 0, -1)
	if uintValue(ok.msg.AVP, avp.EventTrigger, vendor) != 22 {
		t.Fatal("missing allocation success event")
	}
	// A newly requested policy cannot be silently acknowledged as enforced.
	policyAnswer := answerCredit(ok, cfg)
	policyAnswer.AddAVP(policyGroup(avp.QoSInformation, qosValue(1041, 256000)))
	if _, err := policyAnswer.WriteTo(ok.conn); err != nil {
		t.Fatal(err)
	}
	again := receive(t, credits)
	checkReport(again.msg, 2, 0, -1)
	if again.msg.Header.EndToEndID != ok.msg.Header.EndToEndID {
		t.Fatal("changed report ID after unsupported CCA-U policy")
	}
	if _, err := answerCredit(again, cfg).WriteTo(again.conn); err != nil {
		t.Fatal(err)
	}
	waitIdle()
	// A refused modification preserves the active rule and reports its actual state.
	send(retry.conn, rar(96000, false), diam.Success)
	gate <- false
	changed := receive(t, credits)
	checkReport(changed.msg, 3, 0, 10)
	if _, err := answerCredit(changed, cfg).WriteTo(changed.conn); err != nil {
		t.Fatal(err)
	}
	waitIdle()
	retained, _ := lookup(id)
	if retained.DedicatedBearers[7].UplinkMBR != 64000 {
		t.Fatal("refused modification changed effective QoS")
	}
	// One authenticated RAR may have independent rule outcomes (TS 29.212
	// 4.5.12). Wait for both and report the actual status of each by name.
	batch := rar(128000, true)
	other := rar(128000, true)
	second := children(other.AVP, avp.ChargingRuleInstall)[0]
	fields := second.Data.(*diam.GroupedAVP).AVP
	singleAVP(fields, avp.ChargingRuleName, vendor).Data = datatype.OctetString("video-rule")
	singleAVP(children(fields, avp.QoSInformation), avp.QoSClassIdentifier, vendor).Data = datatype.Enumerated(2)
	singleAVP(fields, avp.Precedence, vendor).Data = datatype.Unsigned32(60)
	batch.AddAVP(policyGroup(avp.ChargingRuleInstall, second))
	send(retry.conn, batch, diam.Success)
	send(retry.conn, batch, diam.Success)
	gate <- true
	deadline := time.Now().Add(3 * time.Second)
	for {
		p.mu.Lock()
		stored := p.bindings[id]
		saved := stored.Work != nil && stored.Work.Applied && len(stored.More) == 1 && !stored.More[0].Applied
		p.mu.Unlock()
		if saved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first rule outcome was not durably recorded")
		}
		time.Sleep(time.Millisecond)
	}
	active, _ = lookup(id)
	stop()
	stop = nil
	p, stop = open([]session.Session{active})
	gate <- false
	result := receive(t, credits)
	if uintValue(result.msg.AVP, avp.CCRequestNumber, 0) != 4 || uintValue(result.msg.AVP, avp.EventTrigger, vendor) != 22 {
		t.Fatal("missing success notification or incorrect batch credit number")
	}
	statuses := map[string][2]int64{}
	for _, attr := range result.msg.AVP {
		if attr.Code == chargingRuleReport && attr.VendorID == vendor {
			group, err := diam.DecodeGroupedFromBytes(attr.Data.Serialize(), application, dict.Default)
			if err != nil {
				t.Fatal(err)
			}
			fields := group.AVP
			statuses[string(singleValue(fields, avp.ChargingRuleName, vendor))] = [2]int64{uintValue(fields, pccRuleStatus, vendor), uintValue(fields, ruleFailureCode, vendor)}
		}
	}
	if len(statuses) != 2 || statuses["rx-bedcafe-1"] != [2]int64{0, -1} || statuses["video-rule"] != [2]int64{1, 10} {
		t.Fatalf("wrong per-rule allocation outcomes %v", statuses)
	}
	if _, err := answerCredit(result, cfg).WriteTo(result.conn); err != nil {
		t.Fatal(err)
	}
	waitIdle()
	send(result.conn, batch, diam.Success)
	p.Release(id)
	term := receive(t, credits)
	if uintValue(term.msg.AVP, avp.CCRequestNumber, 0) != 5 || uintValue(term.msg.AVP, avp.CCRequestType, 0) != creditTerminate {
		t.Fatal("incorrect CCR-T sequence")
	}
	if _, err := answerCredit(term, cfg).WriteTo(term.conn); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		p.mu.Lock()
		_, exists := p.bindings[id]
		p.mu.Unlock()
		if !exists {
			break
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	stop = nil
	j, e := controlstate.OpenReplay(cfgJ, inspect)
	if e != nil {
		t.Fatal("drained journal fails legacy replay", e)
	}
	j.Close()
}
