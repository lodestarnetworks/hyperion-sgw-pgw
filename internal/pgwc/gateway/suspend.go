package gateway

import (
	"net/netip"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// suspendedPDNs records PDN connections whose UE the MME suspended for CS
// fallback or SRVCC to a GERAN or UTRAN cell without dual transfer mode (TS
// 23.272 clause 6.3). The SGW stops paging such a UE and discards its
// downlink; this PGW records the state for operations and answers the
// notifications. It is runtime state and is lost on restart.
type suspendedPDNs struct {
	mu   sync.Mutex
	pdns map[uint64]struct{}
}

func (s *suspendedPDNs) set(id uint64, suspended bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, was := s.pdns[id]
	if suspended == was {
		return false
	}
	if suspended {
		if s.pdns == nil {
			s.pdns = make(map[uint64]struct{})
		}
		s.pdns[id] = struct{}{}
	} else {
		delete(s.pdns, id)
	}
	return true
}

func (s *suspendedPDNs) count() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.pdns))
}

// suspendNotification answers Suspend Notification and Resume Notification
// from the SGW (TS 29.274 clauses 7.4.3 to 7.4.6) with their acknowledgements.
func (g *Gateway) suspendNotification(peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	suspend := request.Header.MessageType == gtpv2.MessageSuspendNotification
	responseType := gtpv2.MessageResumeAcknowledge
	if suspend {
		responseType = gtpv2.MessageSuspendAcknowledge
	}
	if !g.config.SuspendNotification {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request)
	}
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok || current.State == session.StateDeleting || current.SGWControl.IP.Unmap() != peer.Addr().Unmap() {
		g.reject("suspend", peer, "unknown PGW S5-C TEID")
		return failureResponse(responseType, 0, gtpv2.CauseContextNotFound, 0)
	}
	if lbi, ok := request.Find(gtpv2.IEEBI, 0); ok {
		if ebi, err := lbi.EBI(); err != nil || ebi != current.EBI {
			g.reject("suspend", peer, "Linked EPS Bearer ID names another PDN connection")
			return failureResponse(responseType, current.SGWControl.TEID, gtpv2.CauseContextNotFound, 0)
		}
	}
	if g.suspended.set(current.ID, suspend) {
		if suspend {
			g.counters.suspends.Add(1)
		} else {
			g.counters.resumes.Add(1)
		}
	}
	return successResponse(responseType, current.SGWControl.TEID, 0)
}
