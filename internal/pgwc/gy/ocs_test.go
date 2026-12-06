package gy

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/diameter"
)

// ccr is what the fake OCS saw in one Credit-Control-Request.
type ccr struct {
	SessionID     string
	Kind, Number  uint32
	Retransmitted bool
	Subscriptions map[int64]string
	IMEISV        string
	Groups        map[uint32]msccSeen
	ChargingID    []byte
	APN           string
	Termination   int64
}

type msccSeen struct {
	Requested bool
	Used      *Usage
	Reason    int64
}

// reply describes an answer; nil Grants answer every requested group with
// defaultGrant.
type reply struct {
	Result   uint32
	Handling *FailureHandling
	Grants   []Grant
	Silent   bool
	Delay    time.Duration
}

type fakeOCS struct {
	t        *testing.T
	host     string
	listener net.Listener
	mu       sync.Mutex
	requests []ccr
	conn     diam.Conn
	answer   func(ccr) reply
	raa, asa chan uint32
	seen     chan ccr
}

func startOCS(t *testing.T, host string, answer func(ccr) reply) *fakeOCS {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	o := &fakeOCS{t: t, host: host, listener: l, answer: answer, raa: make(chan uint32, 8), asa: make(chan uint32, 8), seen: make(chan ccr, 64)}
	server := sm.New(&sm.Settings{OriginHost: datatype.DiameterIdentity(host), OriginRealm: "ocs.test", ProductName: "fake OCS"})
	server.HandleIdx(diam.CommandIndex{AppID: ApplicationID, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(o.creditControl))
	server.HandleIdx(diam.CommandIndex{AppID: ApplicationID, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		code, _, _ := diameter.Result(m)
		o.raa <- uint32(code)
	}))
	server.HandleIdx(diam.CommandIndex{AppID: ApplicationID, Code: diam.AbortSession, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		code, _, _ := diameter.Result(m)
		o.asa <- uint32(code)
	}))
	go diam.Serve(l, server)
	return o
}

func (o *fakeOCS) peer() diameter.Config {
	return diameter.Config{PeerHost: o.host, PeerRealm: "ocs.test", BindIP: "127.0.0.1", PeerAddress: o.listener.Addr().String()}
}

func decodeCCR(m *diam.Message) ccr {
	seen := ccr{
		SessionID:     string(diameter.SingleValue(m.AVP, avp.SessionID, 0)),
		Kind:          uint32(diameter.Unsigned(m.AVP, avp.CCRequestType, 0)),
		Number:        uint32(diameter.Unsigned(m.AVP, avp.CCRequestNumber, 0)),
		Retransmitted: m.Header.CommandFlags&diam.RetransmittedFlag != 0,
		Subscriptions: map[int64]string{},
		Groups:        map[uint32]msccSeen{},
		Termination:   diameter.Unsigned(m.AVP, avp.TerminationCause, 0),
	}
	for _, sub := range diameter.All(m.AVP, avp.SubscriptionID, 0) {
		group := sub.Data.(*diam.GroupedAVP).AVP
		seen.Subscriptions[diameter.Unsigned(group, avp.SubscriptionIDType, 0)] = string(diameter.SingleValue(group, avp.SubscriptionIDData, 0))
	}
	if ue := diameter.Grouped(m.AVP, avp.UserEquipmentInfo, 0); ue != nil {
		seen.IMEISV = string(diameter.SingleValue(ue, avp.UserEquipmentInfoValue, 0))
	}
	for _, mscc := range diameter.All(m.AVP, avpMSCC, 0) {
		group := mscc.Data.(*diam.GroupedAVP).AVP
		rg := uint32(diameter.Unsigned(group, avpRatingGroup, 0))
		entry := msccSeen{Requested: diameter.SingleAVP(group, avpRSU, 0) != nil, Reason: -1}
		if used := diameter.Grouped(group, avpUSU, 0); used != nil {
			u := units(used)
			entry.Used = &Usage{Input: u.Input, Output: u.Output, Seconds: u.Time}
			entry.Reason = diameter.Unsigned(used, avpReportingReason, vendor)
		}
		seen.Groups[rg] = entry
	}
	if service := diameter.Grouped(m.AVP, avpServiceInformation, vendor); service != nil {
		ps := diameter.Grouped(service, avpPSInformation, vendor)
		seen.ChargingID = diameter.SingleValue(ps, avpChargingID, vendor)
		seen.APN = string(diameter.SingleValue(ps, avp.CalledStationID, 0))
	}
	return seen
}

func grantAVP(g Grant) *diam.AVP {
	children := []*diam.AVP{diam.NewAVP(avpRatingGroup, avp.Mbit, 0, datatype.Unsigned32(g.RatingGroup))}
	if g.ResultCode != 0 {
		children = append(children, diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(g.ResultCode)))
	}
	if !g.Units.Empty() {
		children = append(children, unitsAVP(avpGSU, g.Units))
	}
	if g.VolumeThreshold != 0 {
		children = append(children, vendorAVP(avpVolumeThreshold, datatype.Unsigned32(g.VolumeThreshold)))
	}
	if g.TimeThreshold != 0 {
		children = append(children, vendorAVP(avpTimeThreshold, datatype.Unsigned32(g.TimeThreshold)))
	}
	if g.ValidityTime != 0 {
		children = append(children, diam.NewAVP(avpValidityTime, avp.Mbit, 0, datatype.Unsigned32(g.ValidityTime/time.Second)))
	}
	if g.Final != nil {
		fui := []*diam.AVP{diam.NewAVP(avpFinalUnitAction, avp.Mbit, 0, datatype.Enumerated(g.Final.Action))}
		for _, filter := range g.Final.RestrictionFilters {
			fui = append(fui, diam.NewAVP(avpRestrictionFilter, avp.Mbit, 0, datatype.IPFilterRule(filter)))
		}
		children = append(children, diam.NewAVP(avpFUI, avp.Mbit, 0, &diam.GroupedAVP{AVP: fui}))
	}
	return diam.NewAVP(avpMSCC, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

func (o *fakeOCS) creditControl(c diam.Conn, m *diam.Message) {
	seen := decodeCCR(m)
	o.mu.Lock()
	o.requests = append(o.requests, seen)
	o.conn = c
	o.mu.Unlock()
	o.seen <- seen
	r := o.answer(seen)
	if r.Silent {
		return
	}
	if r.Delay != 0 {
		time.Sleep(r.Delay)
	}
	if r.Result == 0 {
		r.Result = resultSuccess
	}
	a := m.Answer(r.Result)
	a.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(seen.SessionID))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(o.host))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
	a.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(ApplicationID))
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(seen.Kind))
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(seen.Number))
	if r.Handling != nil {
		a.NewAVP(avpCCFH, avp.Mbit, 0, datatype.Enumerated(*r.Handling))
	}
	for _, g := range r.Grants {
		a.AddAVP(grantAVP(g))
	}
	a.WriteTo(c)
}

// request sends an OCS-initiated request (RAR or ASR) on the association.
func (o *fakeOCS) request(code uint32, sessionID string, extra ...*diam.AVP) {
	o.mu.Lock()
	conn := o.conn
	o.mu.Unlock()
	m := diam.NewRequest(code, ApplicationID, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(o.host))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("pgw.test"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("pgw.realm"))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(ApplicationID))
	if code == diam.ReAuth {
		m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
	}
	for _, a := range extra {
		m.AddAVP(a)
	}
	if _, err := m.WriteTo(conn); err != nil {
		o.t.Fatal(err)
	}
}

func (o *fakeOCS) next(t *testing.T) ccr {
	t.Helper()
	select {
	case seen := <-o.seen:
		return seen
	case <-time.After(5 * time.Second):
		t.Fatal("the OCS received no request")
		return ccr{}
	}
}
