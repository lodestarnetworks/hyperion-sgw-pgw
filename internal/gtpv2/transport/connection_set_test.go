package transport

import (
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestConnectionSetNonStoringPeerResponses(t *testing.T) {
	ipv4 := gtpv2.IE{Type: gtpv2.IEFQCSID, Instance: 1, Value: []byte{2, 192, 0, 2, 9, 0, 1, 0, 2}}
	op := gtpv2.IE{Type: gtpv2.IEFQCSID, Instance: 1, Value: []byte{0x21, 0, 10, 16, 1, 0, 7}}
	mme := op
	mme.Instance = 0
	ipv6 := gtpv2.IE{Type: gtpv2.IEFQCSID, Instance: 2, Value: []byte{0x11, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 7}}
	for _, test := range []struct {
		name   string
		update bool
		ies    []gtpv2.IE
		cause  uint8
	}{
		{"multiple CSIDs from one SGW", false, []gtpv2.IE{ipv4, op}, gtpv2.CauseRequestRejected},
		{"PGW with IPv6 node ID", false, []gtpv2.IE{ipv6}, gtpv2.CauseRequestRejected},
		{"different failed node roles", false, []gtpv2.IE{ipv4, mme}, gtpv2.CauseInvalidMessageFormat},
		{"missing role", false, nil, gtpv2.CauseConditionalIEMissing},
		{"new MME supports", true, []gtpv2.IE{mme, op}, gtpv2.CauseRequestRejected},
		{"new MME lacks CSID", true, []gtpv2.IE{op}, gtpv2.CauseRequestRejected},
		{"missing SGW", true, []gtpv2.IE{mme}, gtpv2.CauseConditionalIEMissing},
		{"ambiguous SGW", true, []gtpv2.IE{op, op}, gtpv2.CauseInvalidMessageFormat},
		{"update with several IDs", true, []gtpv2.IE{ipv4}, gtpv2.CauseMandatoryIEIncorrect},
	} {
		t.Run(test.name, func(t *testing.T) {
			typ := gtpv2.MessageDeletePDNConnectionSetRequest
			var wantTEID, teid uint32
			if test.update {
				typ = gtpv2.MessageUpdatePDNConnectionSetRequest
				wantTEID = 9
				teid = 8
			}
			req := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: typ, TEID: teid}, IEs: test.ies}
			r := DeclineConnectionSet(req, 9, 12)
			ie, _ := r.Find(gtpv2.IECause, 0)
			rc, ok := r.Find(gtpv2.IERecovery, 0)
			if r.Header.MessageType != typ+1 || r.Header.TEID != wantTEID || !r.Header.HasTEID || ie.Value[0] != test.cause || !ok || rc.Value[0] != 12 {
				t.Fatalf("unexpected set response %+v", r)
			}
			if test.update && test.cause == gtpv2.CauseConditionalIEMissing && (len(ie.Value) != 6 || ie.Value[2] != gtpv2.IEFQCSID || ie.Value[5] != 1) {
				t.Fatal("missing SGW IE reference")
			}
		})
	}
}
