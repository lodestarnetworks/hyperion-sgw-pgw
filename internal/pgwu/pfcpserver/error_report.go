package pfcpserver

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const (
	tunnelErrorQueue   = 256
	tunnelErrorTimeout = 5 * time.Second
)

var errStaleTunnelReport = errors.New("PGW-U tunnel or association superseded")

// tunnelErrorReport is an SGW-U tunnel that answered downlink with a GTP-U
// Error Indication, resolved to its PFCP session and controller.
type tunnelErrorReport struct {
	remote     rules.Tunnel
	upSEID     uint64
	cpSEID     uint64
	controller netip.AddrPort
	epoch      uint64
}

// withTunnelReport resolves a reported tunnel only while every controller has
// completed its replay (the same guard as sending Error Indications), and only
// if the session still forwards to that tunnel.
func (s *Server) withTunnelReport(upSEID uint64, remote rules.Tunnel, action func(tunnelErrorReport)) {
	s.WithReconciledUserPlane(func(epoch uint64) {
		if !s.mu.TryRLock() {
			return
		}
		defer s.mu.RUnlock()
		owner, owned := s.sessionOwner[upSEID]
		current, found := s.store.FindByUPSEID(upSEID)
		if !owned || !found {
			return
		}
		if matched, ok := s.store.LookupRemote(remote); !ok || matched != upSEID {
			return
		}
		action(tunnelErrorReport{remote: remote, upSEID: upSEID, cpSEID: current.CPSEID, controller: owner, epoch: epoch})
	})
}

// QueueTunnelError queues a PFCP Session Report with an Error Indication
// Report (TS 29.244 clause 5.10). It never blocks.
func (s *Server) QueueTunnelError(upSEID uint64, remote rules.Tunnel) {
	s.withTunnelReport(upSEID, remote, func(report tunnelErrorReport) {
		select {
		case s.tunnelErrors <- report:
		default:
			s.tunnelErrorReportsFailed.Add(1)
		}
	})
}

func (s *Server) tunnelErrorWorker(ctx context.Context) {
	for {
		select {
		case report := <-s.tunnelErrors:
			if s.sendTunnelErrorReport(ctx, report) {
				s.tunnelErrorReportsSent.Add(1)
			} else {
				s.tunnelErrorReportsFailed.Add(1)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) sendTunnelErrorReport(parent context.Context, report tunnelErrorReport) bool {
	group, err := pfcp.NewErrorIndicationReportIE(pfcp.TunnelFTEID(report.remote.TEID, report.remote.IP))
	if err != nil {
		return false
	}
	flags, _ := pfcp.NewReportTypeIE(pfcp.ReportErrorIndication)
	ctx, cancel := context.WithTimeout(parent, tunnelErrorTimeout)
	defer cancel()
	// Every transmission re-checks that the session, its controller and the
	// recovery epoch are unchanged; no lock is held while waiting for a reply.
	response, err := s.endpoint.DoGuarded(ctx, report.controller, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportRequest, SEID: report.cpSEID},
		IEs:    []pfcp.IE{flags, group},
	}, func(write func() error) error {
		result := errStaleTunnelReport
		s.withTunnelReport(report.upSEID, report.remote, func(current tunnelErrorReport) {
			if current == report {
				result = write()
			}
		})
		return result
	})
	if err != nil || !response.Header.HasSEID || response.Header.SEID != report.upSEID {
		return false
	}
	causeIE, ok := response.Find(pfcp.IECause)
	if !ok {
		return false
	}
	cause, err := causeIE.Cause()
	return err == nil && cause == pfcp.CauseRequestAccepted
}
