package pfcpclient

import (
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// The PGW-C accepts and records an Error Indication Report instead of
// rejecting it; malformed reports are still rejected.
func TestSessionReportErrorIndicationIsRecorded(t *testing.T) {
	var seen []ErrorIndicationReport
	client := &Client{
		association: &Association{}, upSEIDByCP: map[uint64]uint64{31: 32},
		config: Config{OnErrorIndication: func(report ErrorIndicationReport) { seen = append(seen, report) }},
	}
	remote := pfcp.FTEID{TEID: 0x6006, IPv4: netip.MustParseAddr("10.200.0.10")}
	errorReport, err := pfcp.NewErrorIndicationReportIE(remote)
	if err != nil {
		t.Fatal(err)
	}
	report := func(flags uint8, ies ...pfcp.IE) uint8 {
		t.Helper()
		response := client.handleSessionReport(pfcp.Message{
			Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportRequest, SEID: 31},
			IEs:    append([]pfcp.IE{{Type: pfcp.IEReportType, Value: []byte{flags}}}, ies...),
		})
		causeIE, ok := response.Find(pfcp.IECause)
		if !ok || response.Header.SEID != 32 {
			t.Fatalf("response = %+v", response)
		}
		cause, err := causeIE.Cause()
		if err != nil {
			t.Fatal(err)
		}
		return cause
	}
	if cause := report(pfcp.ReportErrorIndication, errorReport); cause != pfcp.CauseRequestAccepted {
		t.Fatalf("cause = %d", cause)
	}
	if len(seen) != 1 || seen[0].CPSEID != 31 || len(seen[0].Remote) != 1 || seen[0].Remote[0] != (Tunnel{TEID: 0x6006, IP: remote.IPv4}) || client.ErrorIndicationReports() != 1 {
		t.Fatalf("recorded = %+v count=%d", seen, client.ErrorIndicationReports())
	}
	if cause := report(pfcp.ReportErrorIndication); cause != pfcp.CauseMandatoryIEMissing {
		t.Fatalf("missing report cause = %d", cause)
	}
	if cause := report(pfcp.ReportUsage, errorReport); cause != pfcp.CauseMandatoryIEMissing && cause != pfcp.CauseMandatoryIEIncorrect {
		t.Fatalf("report without ERIR cause = %d", cause)
	}
	if cause := report(pfcp.ReportDownlinkData); cause != pfcp.CauseMandatoryIEIncorrect {
		t.Fatalf("downlink data report cause = %d", cause)
	}
	if len(seen) != 1 || client.ErrorIndicationReports() != 1 {
		t.Fatalf("malformed reports were recorded: %+v", seen)
	}
}
