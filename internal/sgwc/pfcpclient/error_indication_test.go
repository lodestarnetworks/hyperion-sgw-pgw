package pfcpclient

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestErrorReportRequiresReconciliationAndCommittedHandler(t *testing.T) {
	client := &Client{association: &Association{}, upSEIDByCP: map[uint64]uint64{7: 9}}
	addr := netip.MustParseAddr("192.0.2.21")
	typ, err := pfcp.NewReportTypeIE(pfcp.ReportErrorIndication)
	if err != nil {
		t.Fatal(err)
	}
	remote, _ := pfcp.NewFTEIDIE(pfcp.FTEID{TEID: 37, IPv4: addr})
	group, _ := pfcp.NewGroupedIE(pfcp.IEErrorIndicationReport, remote)
	msg := pfcp.Message{Header: pfcp.Header{HasSEID: true, SEID: 7}, IEs: []pfcp.IE{typ, group}}
	check := func(want uint8) {
		t.Helper()
		rsp := client.handleSessionReport(context.Background(), msg)
		ie, _ := rsp.Find(pfcp.IECause)
		got, err := ie.Cause()
		if err != nil || got != want || rsp.Header.SEID != 9 {
			t.Fatalf("cause=%d err=%v SEID=%d, want %d for session 9", got, err, rsp.Header.SEID, want)
		}
	}
	var called int
	var failure error
	client.SetErrorIndicationHandler(func(_ context.Context, report ErrorIndication) error {
		called++
		if report != (ErrorIndication{CPSEID: 7, UPSEID: 9, Remote: Tunnel{TEID: 37, IP: addr}}) {
			t.Fatalf("incorrect report: %+v", report)
		}
		return failure
	})
	check(pfcp.CauseNoAssociation)
	if called != 0 {
		t.Fatal("report dispatched during reconciliation")
	}
	client.reconciled = true
	check(pfcp.CauseRequestAccepted)
	failure = errors.New("failed to buffer bearer")
	check(pfcp.CauseSystemFailure)
	client.MarkUnavailable()
	check(pfcp.CauseNoAssociation)
	if called != 2 {
		t.Fatalf("handler invoked %d times", called)
	}
}
