package pfcpclient

import (
	"context"
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var ErrEndMarkersUnavailable = errors.New("pgwc PFCP: worker did not advertise EMPU")

type DownlinkMove struct {
	FAR    uint32
	Remote Tunnel
}

// SwitchRejected reports a cause from the exact transaction and receiving SEID.
// A transport error, malformed reply or unrelated SEID leaves the outcome unknown.
type SwitchRejected = RejectedError

func (c *Client) SupportsEndMarkers() bool {
	assoc, ok := c.Association()
	return ok && assoc.EndMarkers
}

// SwitchDownlinks atomically applies absolute downlink targets in one Sxb
// transaction. Omitted marking and QER IEs retain each bearer's policy.
func (c *Client) SwitchDownlinks(ctx context.Context, s Session, moves []DownlinkMove) error {
	c.pathGate.RLock()
	defer c.pathGate.RUnlock()
	if !c.SupportsEndMarkers() {
		return ErrEndMarkersUnavailable
	}
	if s.CPSEID == 0 || s.UPSEID == 0 || len(moves) == 0 || len(moves) > 11 {
		return errors.New("pgwc PFCP: invalid relocation")
	}
	seen := make(map[uint32]bool, len(moves))
	updates := make([]pfcp.IE, 0, len(moves))
	for _, m := range moves {
		if m.FAR == 0 || seen[m.FAR] {
			return errors.New("pgwc PFCP: invalid or repeated relocation FAR")
		}
		if err := validateTunnel(m.Remote); err != nil {
			return err
		}
		seen[m.FAR] = true
		updates = append(updates, downlinkUpdate(m.FAR, m.Remote, 0, true))
	}
	reply, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageSessionModificationRequest, HasSEID: true, SEID: s.UPSEID}, IEs: updates,
	})
	if err != nil {
		return err
	}
	return switchResult(reply, s.CPSEID)
}

func switchResult(reply pfcp.Message, cpSEID uint64) error {
	causes := pfcp.FindAllIEs(reply.IEs, pfcp.IECause)
	if !reply.Header.HasSEID || len(causes) != 1 {
		return errors.New("pgwc PFCP: incomplete relocation response")
	}
	cause, err := causes[0].Cause()
	if err != nil {
		return err
	}
	if reply.Header.SEID != cpSEID && !(cause == pfcp.CauseSessionNotFound && reply.Header.SEID == 0) {
		return errors.New("pgwc PFCP: uncorrelated relocation response SEID")
	}
	// A worker can lose the result of fsync after writing the complete
	// target. Keep the CP intent until a later absolute replay confirms it.
	if cause == pfcp.CauseSystemFailure {
		return errors.New("pgwc PFCP: worker reported an indeterminate relocation (cause 77)")
	}
	return accepted(reply)
}
