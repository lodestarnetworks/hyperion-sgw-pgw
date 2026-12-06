package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 23.401 5.4.2.2 and TS 29.274 tables 7.2.14.1-1/-2. The
// APN-AMBR-only form has one default EBI and no Bearer Level QoS.
func subscribedRates(req gtpv2.Message, current session.Session) (APNRate, uint8) {
	if req.Header.SequenceNumber < 0x800000 {
		return APNRate{}, gtpv2.CauseMandatoryIEIncorrect
	}
	rates := gtpv2.FindAllIEs(req.IEs, gtpv2.IEAMBR, 0)
	groups := gtpv2.FindAllIEs(req.IEs, gtpv2.IEBearerContext, 0)
	if len(rates) == 0 || len(groups) == 0 {
		return APNRate{}, gtpv2.CauseMandatoryIEMissing
	}
	if len(rates) != 1 || len(groups) != 1 {
		return APNRate{}, gtpv2.CauseMandatoryIEIncorrect
	}
	ul, dl, err := rates[0].AMBR()
	if err != nil || ul == 0 || dl == 0 {
		return APNRate{}, gtpv2.CauseMandatoryIEIncorrect
	}
	fields, err := groups[0].Children()
	if err != nil {
		return APNRate{}, gtpv2.CauseMandatoryIEIncorrect
	}
	ids := gtpv2.FindAllIEs(fields, gtpv2.IEEBI, 0)
	if len(ids) != 1 {
		return APNRate{}, gtpv2.CauseMandatoryIEIncorrect
	}
	ebi, err := ids[0].EBI()
	if err != nil || ebi != current.EBI {
		return APNRate{}, gtpv2.CauseContextNotFound
	}
	if len(fields) != 1 {
		return APNRate{}, gtpv2.CauseServiceNotSupported
	}
	return APNRate{ul, dl}, 0
}

func subscribedRateSender(req gtpv2.Message, current session.Session) uint8 {
	senders := gtpv2.FindAllIEs(req.IEs, gtpv2.IEFTEID, 0)
	if len(senders) == 0 || current.SGWCommandSender == (gtpv2.FTEID{}) {
		return gtpv2.CauseServiceNotSupported
	}
	sender, err := senders[0].FTEID()
	if len(senders) != 1 || err != nil {
		return gtpv2.CauseMandatoryIEIncorrect
	}
	if sender != current.SGWCommandSender {
		return gtpv2.CauseContextNotFound
	}
	return 0
}

// TS 29.274 §7.2.14.1 binds the command to the last advertised SGW
// F-TEID. Retransmissions must match both its request and current PDN
// owner before a volatile 65 or active 97 can bypass the handler.
func subscribedRateGeneration(m gtpv2.Message, s session.Session, epoch uint64) uint64 {
	m.Header.Piggybacked = false
	input, _ := m.MarshalBinary()
	input = binary.BigEndian.AppendUint64(input, epoch)
	input = binary.BigEndian.AppendUint64(input, s.ID)
	input = binary.BigEndian.AppendUint64(input, uint64(s.CreatedAt.UnixNano()))
	input = binary.BigEndian.AppendUint32(input, s.SGWControl.TEID)
	ip := s.SGWControl.IP.As16()
	input = append(input, ip[:]...)
	if ie, err := gtpv2.NewFTEIDIE(0, s.SGWCommandSender); err == nil {
		input = append(input, ie.Value...)
	}
	input = append(input, []byte(s.State)...)
	digest := sha256.Sum256(input)
	return binary.BigEndian.Uint64(digest[:8])
}

func rateFailure(teid uint32, cause uint8) *gtpv2.Message {
	return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageModifyBearerFailureIndication, TEID: teid}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}}
}

func (g *Gateway) subscribedRateCommand(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	s, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok || !request.Header.HasTEID || s.SGWControl.IP != peer.Addr() {
		return rateFailure(0, gtpv2.CauseContextNotFound)
	}
	defer g.policyReleases.Lock(s.ID)()
	defer g.bearerProcedures.Lock(s.ID)()
	s, ok = g.store.Find(s.ID)
	if !ok || s.SGWControl.IP != peer.Addr() || s.State != session.StateActive {
		return rateFailure(0, gtpv2.CauseContextNotFound)
	}
	if cause := subscribedRateSender(request, s); cause != 0 {
		teid := s.SGWControl.TEID
		if cause == gtpv2.CauseContextNotFound {
			teid = 0
		}
		return rateFailure(teid, cause)
	}
	rate, cause := subscribedRates(request, s)
	if cause != 0 {
		return rateFailure(s.SGWControl.TEID, cause)
	}
	now := time.Now().UTC()
	matches := func(c session.SubscribedRateCommand) bool {
		return c.Sequence == request.Header.SequenceNumber && c.Peer == peer
	}
	for _, c := range s.RecentRateCommands {
		if now.Before(c.Until) && matches(c) {
			if c.RequestedUL != rate.Uplink || c.RequestedDL != rate.Downlink {
				return nil // A different body cannot supersede this completed sequence.
			}
			if c.Failure != 0 {
				return rateFailure(s.SGWControl.TEID, c.Failure)
			}
			return nil // The peer already sent a correlated final 98.
		}
	}
	if c := s.RateCommand; c != nil {
		if !matches(*c) {
			return rateFailure(s.SGWControl.TEID, gtpv2.CauseSystemFailure)
		}
		if c.RequestedUL != rate.Uplink || c.RequestedDL != rate.Downlink {
			return nil
		}
	} else {
		if s.Switch != nil || s.BearerCommand != nil || g.releasingPolicy(s) {
			return rateFailure(s.SGWControl.TEID, gtpv2.CauseSystemFailure)
		}
		if _, pending := g.pendingAPNRate(s.GxSessionID); pending {
			return rateFailure(s.SGWControl.TEID, gtpv2.CauseSystemFailure)
		}
		_, hasPlane := g.plane(s).(ratePlane)
		if !hasPlane || !exactSubscribedRate(SessionAPNRate(s)) || s.GxSessionID == "" && !exactSubscribedRate(g.staticSubscribedRate(s, rate)) {
			return rateFailure(s.SGWControl.TEID, gtpv2.CauseServiceNotSupported)
		}
		if g.config.PolicyPeer != nil || s.GxSessionID != "" {
			if max(rate.Uplink, rate.Downlink, s.APNAMBRUplinkBPS, s.APNAMBRDownlinkBPS) > 1<<32-1 {
				return rateFailure(s.SGWControl.TEID, gtpv2.CauseServiceNotSupported)
			}
			// A PCRF may repeat the initial Default-EPS-Bearer-QoS in its CCA-U.
			// Without the original capability/vulnerability pair it cannot be
			// distinguished from a new bearer-level policy decision.
			if _, ok := g.config.PolicyPeer.(SubscribedRatePolicy); !ok || s.GxSessionID == "" || !s.GxDefaultPreemption.Recorded {
				return rateFailure(s.SGWControl.TEID, gtpv2.CauseServiceNotSupported)
			}
		}
		desired := session.SubscribedRateCommand{Peer: peer, HasPriority: request.Header.HasPriority, Priority: request.Header.MessagePriority, Sequence: request.Header.SequenceNumber, CreatedAt: now, Until: now.Add(g.rateCommandLifetime()), RequestedUL: rate.Uplink, RequestedDL: rate.Downlink, RetainedUL: s.APNAMBRUplinkBPS, RetainedDL: s.APNAMBRDownlinkBPS, Phase: session.RateAuthorize}
		teid := s.SGWControl.TEID
		var err error
		persist := func() error {
			s, err = g.store.Update(s.ID, s.Revision, func(row *session.Session) error {
				row.RecentRateCommands = slices.DeleteFunc(row.RecentRateCommands, func(c session.SubscribedRateCommand) bool { return !now.Before(c.Until) })
				if len(row.RecentRateCommands) >= session.MaxCommandReceipts {
					return errors.New("subscribed rate receipt capacity reached")
				}
				row.RateCommand = &desired
				return nil
			})
			return err
		}
		if s.GxSessionID != "" {
			guard, ok := g.config.PolicyPeer.(SubscribedRateReservation)
			if !ok {
				return rateFailure(teid, gtpv2.CauseServiceNotSupported)
			}
			admitted, reserveErr := guard.ReserveSubscribedAPNRate(s.GxSessionID, persist)
			if reserveErr != nil || !admitted {
				return rateFailure(teid, gtpv2.CauseSystemFailure)
			}
		} else {
			err = persist()
		}
		if err != nil {
			return rateFailure(teid, gtpv2.CauseSystemFailure)
		}
	}
	g.rateWork.Store(s.ID, s.RateCommand.CreatedAt)
	return g.advanceSubscribedRate(ctx, s)
}

func (g *Gateway) rateCommandLifetime() time.Duration {
	return max(g.commandLifetime(), 2*gtptransport.DefaultRateS5Window)
}

func (g *Gateway) updateRatePhase(s session.Session, apply func(*session.Session)) (session.Session, error) {
	state := g.holdState(s)
	defer state.unlock()
	actual, ok := state.refreshActive()
	c := s.RateCommand
	if !ok || c == nil || actual.RateCommand == nil || *actual.RateCommand != *c || actual.SGWControl != s.SGWControl || actual.SGWCommandSender != s.SGWCommandSender ||
		actual.PFCPControlSEID != s.PFCPControlSEID || actual.PFCPUserSEID != s.PFCPUserSEID {
		return session.Session{}, errors.New("subscribed rate owner changed")
	}
	return g.store.Update(actual.ID, actual.Revision, func(row *session.Session) error { apply(row); return nil })
}

func (g *Gateway) finishSubscribedRate(s session.Session, cause uint8) error {
	_, err := g.updateRatePhase(s, func(row *session.Session) {
		c := *row.RateCommand
		c.Phase, c.Failure, c.Until = session.RateFinished, cause, time.Now().UTC().Add(g.rateCommandLifetime())
		row.RecentRateCommands = append(row.RecentRateCommands, c)
		row.RateCommand = nil
	})
	if err == nil {
		g.rateWork.Delete(s.ID)
	}
	return err
}

func (g *Gateway) ratePolicyKey(s session.Session) string {
	// No subscriber identity or address. Include immutable PDN identity and
	// admission time because a sequence may be reused after receipt expiry.
	return s.RateCommand.PolicyKey(s.ID)
}

func (g *Gateway) advanceSubscribedRate(ctx context.Context, s session.Session) *gtpv2.Message {
	policy, _ := g.config.PolicyPeer.(SubscribedRatePolicy)
	for s.RateCommand != nil && ctx.Err() == nil {
		c := s.RateCommand
		requested := APNRate{c.RequestedUL, c.RequestedDL}
		retained := APNRate{c.RetainedUL, c.RetainedDL}
		granted := APNRate{c.GrantedUL, c.GrantedDL}
		key := g.ratePolicyKey(s)
		var err error
		switch c.Phase {
		case session.RateAuthorize:
			if s.GxSessionID != "" {
				if policy == nil {
					return nil
				}
				op, cancel := g.operationContext(ctx)
				granted, err = policy.AuthorizeSubscribedAPNRate(op, s.GxSessionID, key, requested, retained)
				cancel()
				if errors.Is(err, ErrSubscribedRateDenied) {
					s, err = g.updateRatePhase(s, func(row *session.Session) { row.RateCommand.Phase = session.RateDecline; row.RateCommand.Failure = 89 })
					if err != nil {
						return nil
					}
					continue
				}
				if err != nil {
					return nil
				}
			} else {
				granted = g.staticSubscribedRate(s, requested)
			}
			if !exactSubscribedRate(granted) {
				return nil
			}
			s, err = g.updateRatePhase(s, func(row *session.Session) {
				row.RateCommand.GrantedUL = granted.Uplink
				row.RateCommand.GrantedDL = granted.Downlink
				if time.Now().Before(c.Until) {
					row.RateCommand.Phase = session.RateOffer
				} else {
					row.RateCommand.Phase = session.RateDecline
					row.RateCommand.Failure = gtpv2.CauseSystemFailure
				}
			})
		case session.RateOffer:
			// Do not reuse a command sequence after its bounded retry horizon.
			// Terminate the uncertain PDN on the confirmed original binding.
			next := session.RateRelease
			if time.Now().Before(c.Until) {
				state := g.sendSubscribedOffer(ctx, s, granted)
				if state == 0 {
					return nil
				}
				if state == gtpv2.CauseRequestAccepted {
					next = session.RateEnforce
				}
			}
			s, err = g.updateRatePhase(s, func(row *session.Session) { row.RateCommand.Phase = next })
		case session.RateEnforce:
			plane, ok := g.plane(s).(ratePlane)
			if !ok {
				return nil
			}
			release, ready := g.admitOwner(s)
			if !ready {
				return nil
			}
			up := userPlaneSession(s)
			op, cancel := g.operationContext(ctx)
			err = plane.SetAPNRate(op, &up, granted.Uplink, granted.Downlink)
			cancel()
			if err != nil {
				release()
				return nil
			}
			s, err = g.updateRatePhase(s, func(row *session.Session) {
				row.APNAMBRUplinkBPS, row.APNAMBRDownlinkBPS = granted.Uplink, granted.Downlink
				row.RateCommand.Phase = session.RateComplete
			})
			release()
		case session.RateComplete, session.RateReportFailure, session.RateDecline:
			applied := c.Phase == session.RateComplete
			if s.GxSessionID != "" {
				if policy == nil {
					return nil
				}
				actual := retained
				if applied {
					actual = granted
				}
				op, cancel := g.operationContext(ctx)
				err = policy.CompleteSubscribedAPNRate(op, s.GxSessionID, key, actual, applied)
				cancel()
				if err != nil {
					return nil
				}
			}
			if c.Phase == session.RateDecline {
				if err := g.finishSubscribedRate(s, c.Failure); err != nil {
					return nil
				}
				return rateFailure(s.SGWControl.TEID, c.Failure)
			}
			if applied {
				_ = g.finishSubscribedRate(s, 0)
				return nil
			}
			// Access and Sxb have already confirmed withdrawal. Complete the
			// policy report before retiring the row and scheduling CCR-T.
			state := g.holdState(s)
			latest, ok := state.refreshActive()
			if ok && latest.RateCommand != nil && *latest.RateCommand == *c && g.store.Delete(latest.ID, latest.Revision) == nil {
				g.releaseResources(latest)
			}
			state.unlock()
			return nil
		case session.RateRelease:
			if err = g.releaseLinkedBearer(ctx, s); err != nil {
				return nil
			}
			s, err = g.updateRatePhase(s, func(row *session.Session) { row.RateCommand.Phase = session.RateDropPlane })
		case session.RateDropPlane:
			release, ready := g.admitOwner(s)
			if !ready {
				return nil
			}
			err = g.removePolicyPlane(ctx, s)
			if err == nil {
				s, err = g.updateRatePhase(s, func(row *session.Session) { row.RateCommand.Phase = session.RateReportFailure })
			}
			release()
		}
		if err != nil {
			return nil
		}
	}
	return nil
}

func (g *Gateway) staticSubscribedRate(s session.Session, requested APNRate) APNRate {
	profile := g.profiles[s.APN]
	return APNRate{effectiveBitrate(profile.APNAMBRUplinkBPS, requested.Uplink), effectiveBitrate(profile.APNAMBRDownlinkBPS, requested.Downlink)}
}

func exactSubscribedRate(r APNRate) bool {
	ie, err := gtpv2.NewAMBRIE(0, r.Uplink, r.Downlink)
	if err != nil {
		return false
	}
	u, d, err := ie.AMBR()
	return err == nil && r.Uplink != 0 && r.Downlink != 0 && u == r.Uplink && d == r.Downlink
}

// A positive result must identify the requested default EBI. A refusal
// may omit grouped IEs (TS 29.274 6.1.1). All other outcomes stay pending.
func (g *Gateway) sendSubscribedOffer(ctx context.Context, s session.Session, rate APNRate) uint8 {
	c := s.RateCommand
	ebi, _ := gtpv2.NewEBIIE(s.EBI, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
	ambr, _ := gtpv2.NewAMBRIE(0, rate.Uplink, rate.Downlink)
	msg := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: s.SGWControl.TEID}, IEs: []gtpv2.IE{ambr, group}}
	if c.HasPriority && len(g.config.Transport.PriorityDSCP) != 0 {
		msg.Header.HasPriority = true
		msg.Header.MessagePriority = c.Priority
	}
	g.counters.updateBearerRequests.Add(1)
	op, cancel := context.WithDeadline(ctx, minTime(c.Until, time.Now().Add(gtptransport.DefaultRateS5Window)))
	defer cancel()
	ack, err := g.s5.DoTriggeredUpdateBearer(op, c.Peer, c.Sequence, msg)
	if err != nil || !ack.Header.HasTEID {
		return 0
	}
	causes := gtpv2.FindAllIEs(ack.IEs, gtpv2.IECause, 0)
	if len(causes) != 1 {
		return 0
	}
	cause, err := causes[0].Cause()
	if err != nil {
		return 0
	}
	if cause.Value == gtpv2.CauseContextNotFound && ack.Header.TEID == 0 {
		return cause.Value
	}
	if ack.Header.TEID != s.PGWControl.TEID {
		return 0
	}
	if cause.Value >= 64 {
		if groups := gtpv2.FindAllIEs(ack.IEs, gtpv2.IEBearerContext, 0); len(groups) > 0 {
			if len(groups) != 1 {
				return 0
			}
			fields, err := groups[0].Children()
			if err != nil {
				return 0
			}
			ids := append(gtpv2.FindAllIEs(fields, gtpv2.IEEBI, 0), gtpv2.FindAllIEs(fields, gtpv2.IEEBI, 1)...)
			out := gtpv2.FindAllIEs(fields, gtpv2.IECause, 0)
			if len(ids) != 1 || len(out) != 1 {
				return 0
			}
			id, err := ids[0].EBI()
			c, e := out[0].Cause()
			if err != nil || e != nil || id != s.EBI || c.Value < 64 {
				return 0
			}
		}
		g.counters.updateBearerRejected.Add(1)
		return cause.Value
	}
	if cause.Value != gtpv2.CauseRequestAccepted || parseBearerResponse(ack, s.PGWControl.TEID, s.EBI) != nil {
		return 0
	}
	g.counters.updateBearerAccepted.Add(1)
	return gtpv2.CauseRequestAccepted
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (g *Gateway) runSubscribedRates(ctx context.Context) {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	active := sync.Map{}
	limit := make(chan struct{}, 4)
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			g.rateWork.Range(func(key, scheduled any) bool {
				id := key.(uint64)
				if _, busy := active.LoadOrStore(id, struct{}{}); busy {
					return true
				}
				select {
				case limit <- struct{}{}:
				default:
					active.Delete(id)
					return false
				}
				workers.Go(func() {
					defer func() { <-limit; active.Delete(id) }()
					s, ok := g.store.Find(id)
					if !ok || s.RateCommand == nil {
						g.rateWork.CompareAndDelete(id, scheduled)
						return
					}
					peer := s.RateCommand.Peer
					release, err := g.acceptPeer(peer, gtpv2.Message{})
					if err != nil {
						return
					}
					defer release()
					defer g.policyReleases.Lock(id)()
					defer g.bearerProcedures.Lock(id)()
					s, ok = g.store.Find(id)
					if ok && s.State == session.StateActive && s.RateCommand != nil && s.RateCommand.Peer == peer {
						r := g.advanceSubscribedRate(ctx, s)
						if r != nil {
							c := s.RateCommand
							r.Header.SequenceNumber = c.Sequence
							r.Header.HasPriority, r.Header.MessagePriority = c.HasPriority, c.Priority
							_ = g.s5.SendModifyOutcome(c.Peer, *r)
						}
					}
				})
				return true
			})
		}
	}
}

func withdrawingSubscribedRate(s session.Session) bool {
	c := s.RateCommand
	return c != nil && (c.Phase == session.RateRelease || c.Phase == session.RateReportFailure || c.Phase == session.RateDropPlane)
}
