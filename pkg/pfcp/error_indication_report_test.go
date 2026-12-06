package pfcp

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

// Golden bytes per TS 29.244: Report Type (39) with ERIR (bit 3) and an Error
// Indication Report (99) holding one Remote F-TEID (21) with V4 set.
func TestErrorIndicationReportGolden(t *testing.T) {
	reportType, err := NewReportTypeIE(ReportErrorIndication)
	if err != nil {
		t.Fatal(err)
	}
	report, err := NewErrorIndicationReportIE(FTEID{TEID: 0x0a0b0c0d, IPv4: netip.MustParseAddr("10.100.100.7")})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := MarshalIEs([]IE{reportType, report})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0, 39, 0, 1, 0x04,
		0, 99, 0, 13,
		0, 21, 0, 9, 0x01, 0x0a, 0x0b, 0x0c, 0x0d, 10, 100, 100, 7,
	}
	if !bytes.Equal(wire, want) {
		t.Fatalf("wire = % x\nwant % x", wire, want)
	}
	decoded, err := ParseIEs(wire)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := decoded[0].ReportType()
	if err != nil || flags != ReportErrorIndication {
		t.Fatalf("Report Type = %#x, %v", flags, err)
	}
	remotes, err := decoded[1].ErrorIndicationReport()
	if err != nil || len(remotes) != 1 || remotes[0].TEID != 0x0a0b0c0d || remotes[0].IPv4 != netip.MustParseAddr("10.100.100.7") {
		t.Fatalf("remotes = %+v, %v", remotes, err)
	}
}

func TestErrorIndicationReportRejectsMalformedValues(t *testing.T) {
	if _, err := NewErrorIndicationReportIE(); !errors.Is(err, ErrMalformedIE) {
		t.Fatalf("empty report err = %v", err)
	}
	if _, err := NewErrorIndicationReportIE(FTEID{TEID: 0, IPv4: netip.MustParseAddr("10.0.0.1")}); err == nil {
		t.Fatal("zero remote TEID accepted")
	}
	empty, err := NewGroupedIE(IEErrorIndicationReport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := empty.ErrorIndicationReport(); !errors.Is(err, ErrMissingIE) {
		t.Fatalf("report without Remote F-TEID err = %v", err)
	}
	if _, err := (IE{Type: IEDownlinkDataReport}).ErrorIndicationReport(); !errors.Is(err, ErrMalformedIE) {
		t.Fatalf("wrong IE type err = %v", err)
	}
	broken := IE{Type: IEErrorIndicationReport, Value: []byte{0, 21, 0, 2, 0x01}}
	if _, err := broken.ErrorIndicationReport(); err == nil {
		t.Fatal("truncated Remote F-TEID accepted")
	}
	for _, flags := range []uint8{0, 1 << 3, 1 << 7} {
		if _, err := NewReportTypeIE(flags); err == nil {
			t.Fatalf("unsupported Report Type %#x accepted", flags)
		}
	}
	if _, err := NewReportTypeIE(ReportDownlinkData | ReportErrorIndication); err != nil {
		t.Fatalf("combined report types rejected: %v", err)
	}
}
