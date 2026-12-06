package pfcpclient

import (
	"context"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// RestoreGates restores every bearer QER in one modification after the PGW-C
// has durably recorded the UP-SEID of a gated replacement. The aggregate QER,
// FARs and usage rules are unchanged. TS 29.244 tables 7.5.4.1-1 and 7.5.4.5-1.
func (c *Client) RestoreGates(ctx context.Context, s Session, plan Establishment) error {
	c.pathGate.RLock()
	defer c.pathGate.RUnlock()
	if err := validateClientSession(&s); err != nil {
		return err
	}
	def, err := gatedQER(pfcp.IEUpdateQER, defaultRuleIDs().QER, plan.UplinkBitrate, plan.DownlinkBitrate, c.config.EnterpriseID, plan.QCI, plan.ARP, !plan.DefaultGateClosed)
	if err != nil {
		return err
	}
	updates := []pfcp.IE{def}
	for _, b := range plan.AdditionalBearers {
		qer, err := gatedQER(pfcp.IEUpdateQER, b.Rules.QER, b.UplinkBitrate, b.DownlinkBitrate, c.config.EnterpriseID, b.QCI, b.ARP, !b.GateClosed)
		if err != nil {
			return err
		}
		updates = append(updates, qer)
	}
	reply, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageSessionModificationRequest, HasSEID: true, SEID: s.UPSEID}, IEs: updates})
	if err != nil {
		return err
	}
	return switchResult(reply, s.CPSEID)
}
