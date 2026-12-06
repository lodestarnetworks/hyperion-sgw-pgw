package pfcpclient

import (
	"context"
	"errors"
	"fmt"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// quotaURR encodes an online-charging URR (TS 29.244 tables 7.5.2.4-1 and
// 7.5.4.4-1). Only provisioned limits arm a corresponding trigger.
func quotaURR(groupType uint16, q Quota) (pfcp.IE, error) {
	if q.URRID == 0 {
		return pfcp.IE{}, errors.New("pgwc PFCP: quota URR requires an ID")
	}
	id, err := pfcp.NewUint32IE(pfcp.IEURRID, q.URRID)
	if err != nil {
		return pfcp.IE{}, err
	}
	method, err := pfcp.NewMeasurementMethodIE(true, q.HasTime || q.TimeThreshold != 0)
	if err != nil {
		return pfcp.IE{}, err
	}
	var flags uint32
	if q.Unlimited && (q.HasVolume || q.HasTime || q.VolumeThreshold != 0 || q.TimeThreshold != 0) {
		return pfcp.IE{}, errors.New("pgwc PFCP: unlimited grant contains a quota or threshold")
	}
	if (q.HasTotal || q.HasUplink || q.HasDownlink || q.VolumeThreshold != 0) && !q.HasVolume ||
		q.TimeThreshold != 0 && !q.HasTime || !q.Unlimited && !q.HasVolume && !q.HasTime {
		return pfcp.IE{}, errors.New("pgwc PFCP: inconsistent quota dimensions")
	}
	hasTotal := q.HasVolume && (q.HasTotal || !q.HasUplink && !q.HasDownlink)
	if hasTotal && q.VolumeThreshold > q.VolumeTotal || q.HasTime && q.TimeThreshold > q.TimeSeconds {
		return pfcp.IE{}, errors.New("pgwc PFCP: threshold exceeds grant")
	}
	children := []pfcp.IE{id, method}
	if q.HasVolume {
		flags |= pfcp.ReportingTriggerVolumeQuota
		volume, err := pfcp.NewVolumeQuotaIE(pfcp.VolumeQuota{HasTotal: hasTotal, Total: q.VolumeTotal,
			HasUplink: q.HasUplink, Uplink: q.Uplink, HasDownlink: q.HasDownlink, Downlink: q.Downlink})
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, volume)
	}
	if q.HasTime {
		flags |= pfcp.ReportingTriggerTimeQuota
		children = append(children, pfcp.NewTimeQuotaIE(q.TimeSeconds))
	}
	if q.VolumeThreshold != 0 {
		threshold, err := pfcp.NewTotalVolumeThresholdIE(q.VolumeThreshold)
		if err != nil {
			return pfcp.IE{}, err
		}
		flags |= pfcp.ReportingTriggerVolumeThreshold
		children = append(children, threshold)
	}
	if q.TimeThreshold != 0 {
		threshold, err := pfcp.NewTimeThresholdIE(q.TimeThreshold)
		if err != nil {
			return pfcp.IE{}, err
		}
		flags |= pfcp.ReportingTriggerTimeThreshold
		children = append(children, threshold)
	}

	triggers, err := pfcp.NewReportingTriggersIE(flags)
	if err != nil {
		return pfcp.IE{}, err
	}
	children = append(children, triggers)
	return pfcp.NewGroupedIE(groupType, children...)
}

// UpdateQuotas re-provisions online-charging URRs with new grants (Update
// URR); the PGW-U counts each from now.
func (c *Client) UpdateQuotas(ctx context.Context, session *Session, quotas []Quota) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 || len(quotas) == 0 {
		return errors.New("pgwc PFCP: invalid quota update")
	}
	ies := make([]pfcp.IE, 0, len(quotas))
	seen := make(map[uint32]bool, len(quotas))
	for _, quota := range quotas {
		if seen[quota.URRID] {
			return fmt.Errorf("pgwc PFCP: duplicate quota update for URR %d", quota.URRID)
		}
		seen[quota.URRID] = true
		urr, err := quotaURR(pfcp.IEUpdateURR, quota)
		if err != nil {
			return err
		}
		ies = append(ies, urr)
	}
	// A lost response can follow an installed, partly spent grant. Even a
	// same-sequence retransmission can miss the peer's bounded duplicate cache.
	return c.sendModification(ctx, session, "update PGW-U quota", ies, c.endpoint.DoOnce)
}
