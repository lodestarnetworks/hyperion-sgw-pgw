package pfcpserver

import (
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var errAlreadySwitched = errors.New("PGW-U: all requested old paths already switched")

type markerPlan struct {
	previous             *rules.Session
	sends                []func() error
	requested, unchanged int
}

func (s *Server) planEndMarker(plan *markerPlan, far decodedFAR) error {
	plan.requested++
	previous := plan.previous
	if s.config.EndMarkers == nil {
		return errors.New("PGW-U: sending End Markers is not enabled")
	}
	id := previous.DownlinkFARID
	if id == 0 {
		id = 2
	}
	local, old, mark := previous.Local, previous.Remote, previous.DownlinkMark
	if id != far.id {
		found := false
		for _, b := range previous.DedicatedBearers {
			if b.DownlinkFARID == far.id {
				local, old, mark = b.Local, b.Remote, b.DownlinkMark
				found = true
				break
			}
		}
		if !found {
			return pfcp.RuleIEErrorf(pfcp.RuleFAR, far.id, pfcp.IEFARID, "no previous bearer for End Marker")
		}
	}
	if old.IP == far.outer.TunnelAddress() && old.TEID == far.outer.TEID {
		if far.mark == 0 {
			plan.unchanged++
		}
		return nil
	}
	send, err := s.config.EndMarkers.PrepareEndMarker(local, old, mark)
	if err != nil {
		return err
	}
	plan.sends = append(plan.sends, send)
	return nil
}
