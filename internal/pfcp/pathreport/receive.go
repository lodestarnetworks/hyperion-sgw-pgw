package pathreport

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"strings"
)

// Receive validates one node-scoped report before delivering any path events.
// The caller holds its association epoch stable and verifies the UDP source.
func Receive(request pfcp.Message, local, remote netip.Addr, fqdn string, ready bool, accept func(pfcp.NodePathReport)) *pfcp.Message {
	node, _ := pfcp.NewNodeIDIE(local, "")
	reply := func(cause uint8) *pfcp.Message {
		return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageNodeReportResponse}, IEs: []pfcp.IE{node, pfcp.NewCauseIE(cause)}}
	}
	if !ready {
		return reply(pfcp.CauseNoAssociation)
	}
	if request.Header.HasSEID {
		return reply(pfcp.CauseRequestRejected)
	}
	report, err := pfcp.DecodeNodePathReport(request.IEs)
	if err != nil {
		var detail pfcp.PathReportError
		if errors.As(err, &detail) {
			msg := reply(detail.Cause)
			if detail.Cause != pfcp.CauseServiceNotSupported {
				msg.WithOffendingIE(detail.OffendingIE)
			}
			return msg
		}
		return reply(pfcp.CauseRequestRejected)
	}
	if report.Node != remote || !strings.EqualFold(report.NodeFQDN, fqdn) {
		return reply(pfcp.CauseNoAssociation)
	}
	accept(report)
	return reply(pfcp.CauseRequestAccepted)
}
