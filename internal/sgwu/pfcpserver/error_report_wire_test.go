package pfcpserver

import (
	"context"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestErrorReportRechecksOwnerBeforeSendingPFCP(t *testing.T) {
	ip := netip.MustParseAddr("127.89.4.1")
	peer := netip.MustParseAddr("127.89.4.2")
	remote := rules.FTEID{IP: netip.MustParseAddr("127.89.4.3"), TEID: 90}
	st := rules.NewStore()
	makeSession := func(seed uint64) rules.Session {
		s, err := st.Create(rules.Session{UPSEID: seed, CPSEID: seed + 100, PDRs: map[uint16]rules.PDR{1: {ID: 1, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: uint32(seed + 10), IP: ip}, FARID: 1}}, FARs: map[uint32]rules.FAR{1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &remote}}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	initial := makeSession(11)
	got := make(chan pfcp.Message, 2)
	var handover atomic.Bool
	modified := make(chan error, 1)
	cp, err := pfcptransport.Listen(netip.AddrPortFrom(peer, 0), func(_ context.Context, _ netip.AddrPort, m pfcp.Message) (*pfcp.Message, error) {
		got <- m
		if handover.CompareAndSwap(true, false) {
			_, err := st.Update(initial.UPSEID, initial.Revision, func(session *rules.Session) error {
				far := session.FARs[1]
				far.OuterHeader.TEID++
				return nil
			})
			modified <- err
			return nil, nil
		}
		return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, SEID: initial.UPSEID, MessageType: pfcp.MessageSessionReportResponse}, IEs: []pfcp.IE{pfcp.NewCauseIE(pfcp.CauseRequestAccepted)}}, nil
	}, pfcptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	config := pfcptransport.DefaultConfig()
	config.RetransmitTimeout = 60 * time.Millisecond
	srv, err := New(Config{Listen: netip.AddrPortFrom(ip, 0), Advertise: ip, AccessUserIP: ip, CoreUserIP: ip, AllowedCP: []netip.Addr{peer}, ReportTimeout: time.Second, Transport: config}, st)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); _ = cp.Close(); _ = srv.Close() }()
	go cp.Serve(ctx)
	go srv.endpoint.Serve(ctx)
	srv.sessionOwner[initial.UPSEID] = cp.LocalAddr()
	srv.associations.Setup(peer, peer, "", time.Now())
	srv.QueueAccessError(remote)
	if len(srv.errorReports) != 0 {
		t.Fatal("queued before CP finished replay")
	}
	srv.associations.ConfirmReplay(peer, srv.associations.SetupEpoch(peer))
	queue := func() accessErrorReport {
		t.Helper()
		srv.QueueAccessError(remote)
		select {
		case r := <-srv.errorReports:
			return r
		default:
			t.Fatal("expected report")
			return accessErrorReport{}
		}
	}
	stale := queue()
	ambiguous := makeSession(12)
	srv.QueueAccessError(remote)
	if len(srv.errorReports) != 0 {
		t.Fatal("ambiguous tunnel queued")
	}
	srv.sendErrorReport(ctx, stale)
	if len(got) != 0 {
		t.Fatal("stale report went to CP")
	}
	if err := st.Delete(ambiguous.UPSEID, ambiguous.Revision); err != nil {
		t.Fatal(err)
	}
	srv.sendErrorReport(ctx, queue())
	select {
	case m := <-got:
		if m.Header.SEID != initial.CPSEID || m.Header.MessageType != pfcp.MessageSessionReportRequest {
			t.Fatalf("report header %+v", m.Header)
		}
		typ, _ := m.Find(pfcp.IEReportType)
		mask, _ := typ.ReportType()
		group, _ := m.Find(pfcp.IEErrorIndicationReport)
		ies, err := group.Children()
		if err != nil || mask != pfcp.ReportErrorIndication || len(ies) != 1 {
			t.Fatalf("bad PFCP error report: %+v", m)
		}
		tunnel, err := ies[0].FTEID()
		if err != nil || tunnel.IPv4 != remote.IP || tunnel.TEID != remote.TEID {
			t.Fatalf("reported %+v: %v", tunnel, err)
		}
	default:
		t.Fatal("no PFCP message delivered")
	}

	// Move the FAR on receipt of the first report but withhold its reply. A
	// retransmission of that ERIR must not reach the wire after the move.
	before := cp.Counters().Received
	handover.Store(true)
	srv.sendErrorReport(ctx, queue())
	select {
	case err := <-modified:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("first report did not reach the controller")
	}
	if datagrams := cp.Counters().Received - before; datagrams != 1 {
		t.Fatalf("controller received %d datagrams across handover, want one", datagrams)
	}
	if srv.endpoint.Counters().Retransmitted != 0 {
		t.Fatal("stale ERIR was retransmitted")
	}
}
