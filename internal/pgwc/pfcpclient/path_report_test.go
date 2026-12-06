package pfcpclient

import (
	"context"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestNodeReportScopesValidationAndManagement(t *testing.T) {
	cp := netip.MustParseAddr("fd00::1")
	remote := netip.MustParseAddrPort("[fd00::2]:8805")
	peer := netip.MustParseAddr("192.0.2.55")
	var events []bool
	c := &Client{config: Config{Advertise: cp, Remote: remote, OnPathReport: func(p netip.Addr, up bool) {
		if p != peer {
			t.Fatal("wrong GTP-U path")
		}
		events = append(events, up)
	}}}
	request := pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageNodeReportRequest}}
	request.IEs, _ = pfcp.PathReportIEs(remote.Addr(), peer, false)
	check := func(want uint8, offending uint16) {
		t.Helper()
		res, err := c.handle(context.Background(), remote, request)
		if err != nil || res == nil || res.Header.HasSEID || res.Header.MessageType != pfcp.MessageNodeReportResponse {
			t.Fatal("incorrect node response", err)
		}
		id, _ := res.Find(pfcp.IENodeID)
		addr, _, _ := id.NodeID()
		ci, _ := res.Find(pfcp.IECause)
		cause, _ := ci.Cause()
		if addr != cp || cause != want {
			t.Fatalf("Node ID or cause mismatch: cause %d, want %d", cause, want)
		}
		detail := res.RejectionDetails()
		if detail.OffendingIE != offending {
			t.Fatal("wrong rejection details", detail)
		}
	}
	if r, _ := c.handle(context.Background(), netip.AddrPortFrom(peer, 8805), request); r != nil {
		t.Fatal("unconfigured PFCP peer received a response")
	}
	check(pfcp.CauseNoAssociation, 0)
	c.association = &Association{NodeAddress: remote.Addr()}
	check(pfcp.CauseNoAssociation, 0)
	c.reconciled = true
	check(pfcp.CauseRequestAccepted, 0)
	request.IEs, _ = pfcp.PathReportIEs(remote.Addr(), peer, true)
	check(pfcp.CauseRequestAccepted, 0)
	request.IEs, _ = pfcp.PathReportIEs(cp, peer, true)
	check(pfcp.CauseNoAssociation, 0)
	request.IEs, _ = pfcp.PathReportIEs(remote.Addr(), peer, true)
	request.IEs = request.IEs[:2]
	check(pfcp.CauseConditionalIEMissing, pfcp.IEUserPlanePathRecoveryReport)
	failed, recovered := c.PathReportCounts()
	if failed != 1 || recovered != 1 || len(events) != 2 || events[0] || !events[1] {
		t.Fatal("incorrect accepted state or counters")
	}
}

func TestPathReportRetryAndWorkerEpochOnUDP(t *testing.T) {
	addr := netip.MustParseAddr("127.0.0.1")
	up, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	c, err := New(Config{Advertise: addr, Listen: netip.AddrPortFrom(addr, 0), Remote: up.LocalAddr().(*net.UDPAddr).AddrPort(), Transport: pfcptransport.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.association = &Association{NodeAddress: addr}
	c.reconciled = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Serve(ctx) }()
	defer func() { cancel(); c.Close(); <-done }()
	peer := netip.MustParseAddr("192.0.2.14")
	ies, err := pfcp.PathReportIEs(addr, peer, false)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := (pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageNodeReportRequest, SequenceNumber: 423}, IEs: ies}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	send := func(want uint8) {
		t.Helper()
		if err := up.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := up.WriteToUDPAddrPort(packet, c.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var data [256]byte
		n, _, err := up.ReadFromUDPAddrPort(data[:])
		if err != nil {
			t.Fatal(err)
		}
		response, err := pfcp.ParseMessage(data[:n])
		if err != nil {
			t.Fatal(err)
		}
		ci, _ := response.Find(pfcp.IECause)
		cause, _ := ci.Cause()
		if response.Header.MessageType != 13 || response.Header.HasSEID || response.Header.SequenceNumber != 423 || cause != want {
			t.Fatalf("response scope or cause %d for %d", cause, want)
		}
	}
	send(pfcp.CauseRequestAccepted)
	send(pfcp.CauseRequestAccepted)
	if n, _ := c.PathReportCounts(); n != 1 {
		t.Fatal("duplicate notification counted twice")
	}
	c.MarkUnavailable()
	send(pfcp.CauseNoAssociation)
	if n, _ := c.PathReportCounts(); n != 1 {
		t.Fatal("stale report counted after peer loss")
	}
}

// Sharded PGW-C allocates a client per worker. Equal sequence values on
// independent associations must never transfer their report or epoch state.
func TestSiblingWorkerReportsHaveIndependentEpochs(t *testing.T) {
	cp := netip.MustParseAddr("10.90.3.1")
	sgw := netip.MustParseAddr("10.90.4.1")
	firstIP := netip.MustParseAddr("10.90.3.2")
	secondIP := netip.MustParseAddr("10.90.3.3")
	client := func(worker netip.Addr) *Client {
		return &Client{config: Config{Advertise: cp, Remote: netip.AddrPortFrom(worker, 8805)}, association: &Association{NodeAddress: worker}, reconciled: true}
	}
	first, second := client(firstIP), client(secondIP)
	send := func(c *Client, source netip.Addr, node netip.Addr, recovered bool) uint8 {
		t.Helper()
		ie, err := pfcp.PathReportIEs(node, sgw, recovered)
		if err != nil {
			t.Fatal(err)
		}
		req := pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageNodeReportRequest, SequenceNumber: 144}, IEs: ie}
		resp, err := c.handle(context.Background(), netip.AddrPortFrom(source, 8805), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp == nil {
			return 0
		}
		body, _ := resp.Find(pfcp.IECause)
		cause, _ := body.Cause()
		return cause
	}
	if send(first, firstIP, firstIP, false) != pfcp.CauseRequestAccepted || send(second, firstIP, firstIP, false) != 0 || send(second, secondIP, firstIP, false) != pfcp.CauseNoAssociation {
		t.Fatal("worker report accepted on incorrect association")
	}
	first.MarkUnavailable()
	if send(first, firstIP, firstIP, true) != pfcp.CauseNoAssociation || send(second, secondIP, secondIP, true) != pfcp.CauseRequestAccepted {
		t.Fatal("worker outage affected independent control ownership")
	}
	a, b := first.PathReportCounts()
	c, d := second.PathReportCounts()
	if a != 1 || b != 0 || c != 0 || d != 1 {
		t.Fatal(a, b, c, d)
	}
}
