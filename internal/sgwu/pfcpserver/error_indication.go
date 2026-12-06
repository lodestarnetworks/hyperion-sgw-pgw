package pfcpserver

import (
	"context"
	"errors"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var errStaleAccessReport = errors.New("SGW-U access tunnel or association superseded")

type accessErrorReport struct {
	remote     rules.FTEID
	session    rules.AccessTunnel
	controller netip.AddrPort
	epoch      uint64
}

func (s *Server) withAccessReport(remote rules.FTEID, action func(accessErrorReport)) {
	s.WithReconciledUserPlane(func(epoch uint64) {
		if !s.mu.TryRLock() {
			return
		}
		defer s.mu.RUnlock()
		s.store.WithAccessTunnelOwner(remote, func(session rules.AccessTunnel) {
			if owner, ok := s.sessionOwner[session.UPSEID]; ok {
				action(accessErrorReport{remote: remote, session: session, controller: owner, epoch: epoch})
			}
		})
	})
}

func (s *Server) QueueAccessError(remote rules.FTEID) {
	s.withAccessReport(remote, func(report accessErrorReport) {
		select {
		case s.errorReports <- report:
		default:
			s.errorReportsFailed.Add(1)
		}
	})
}

func (s *Server) sendErrorReport(parent context.Context, report accessErrorReport) {
	fteid, err := pfcp.NewFTEIDIE(pfcp.TunnelFTEID(report.remote.TEID, report.remote.IP))
	if err != nil {
		return
	}
	group, err := pfcp.NewGroupedIE(pfcp.IEErrorIndicationReport, fteid)
	if err != nil {
		return
	}
	flags, _ := pfcp.NewReportTypeIE(pfcp.ReportErrorIndication)
	ctx, cancel := context.WithTimeout(parent, s.config.ReportTimeout)
	defer cancel()
	// PFCP may modify the same session before acknowledging this report.
	// Never hold the association or rules lock across the request.
	response, err := s.endpoint.DoGuarded(ctx, report.controller, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportRequest, SEID: report.session.CPSEID},
		IEs:    []pfcp.IE{flags, group},
	}, func(write func() error) error {
		result := errStaleAccessReport
		s.withAccessReport(report.remote, func(current accessErrorReport) {
			if current == report {
				result = write()
			}
		})
		return result
	})

	if err == nil && response.Header.HasSEID && response.Header.SEID == report.session.UPSEID {
		if ie, ok := response.Find(pfcp.IECause); ok {
			if cause, err := ie.Cause(); err == nil && cause == pfcp.CauseRequestAccepted {
				s.errorReportsSent.Add(1)
				return
			}
		}
	}
	s.errorReportsFailed.Add(1)
}
