package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Old journals retain only the selected address. A fresh Create Session or a
// confirmed owner-bearing Modify Bearer records the full F-TEID for this profile.
func (g *Gateway) commandSender(offer gtpv2.FTEID) gtpv2.FTEID {
	if !g.config.MMEDedicatedBearerDelete && !g.config.HSSSubscribedAPNAMBR {
		return gtpv2.FTEID{}
	}
	return offer
}

// TS 23.401 §5.4.4.2 and TS 29.274 §§7.2.9, 7.2.17. On a static-PCC
// PDN the local decision permits removal of the requested dedicated bearer.
// Dynamic PCC needs a loss-of-resources exchange with the PCRF first.
func (g *Gateway) deleteBearerCommand(ctx context.Context, peer netip.AddrPort, req gtpv2.Message) *gtpv2.Message {
	g.counters.deleteBearerRequests.Add(1)
	s, ok := g.store.FindByControlTEID(req.Header.TEID)
	reject := func(teid uint32, cause uint8) *gtpv2.Message {
		g.counters.deleteBearerRejected.Add(1)
		g.counters.rejected.Add(1)
		return deleteCommandFailure(req, teid, cause)
	}
	if !ok || !req.Header.HasTEID || s.SGWControl.IP != peer.Addr() {
		return reject(0, gtpv2.CauseContextNotFound)
	}
	defer g.bearerProcedures.Lock(s.ID)()
	state := g.holdState(s)
	defer state.unlock()
	s, ok = state.refreshActive()
	if !ok || s.SGWControl.IP != peer.Addr() {
		return reject(0, gtpv2.CauseContextNotFound)
	}
	teid := s.SGWControl.TEID
	if s.RateCommand != nil {
		return reject(teid, gtpv2.CauseSystemFailure)
	}
	// TS 29.274 table 7.2.17.1-1 requires any received Sender F-TEID to
	// match the current SGW binding on the family of this S5-C hop.
	senders := gtpv2.FindAllIEs(req.IEs, gtpv2.IEFTEID, 0)
	if len(senders) > 1 {
		return reject(0, gtpv2.CauseMandatoryIEIncorrect)
	}
	if len(senders) == 1 {
		sender, err := senders[0].FTEID()
		if err == nil && s.SGWCommandSender == (gtpv2.FTEID{}) {
			return reject(teid, gtpv2.CauseServiceNotSupported)
		}
		if err != nil || sender != s.SGWCommandSender {
			return reject(0, gtpv2.CauseContextNotFound)
		}
	}
	ebi, cause := staticCommandEBI(req)
	if cause != 0 {
		return reject(teid, cause)
	}
	seq := req.Header.SequenceNumber
	if seq < 0x800000 || seq > 0xffffff {
		return reject(teid, gtpv2.CauseMandatoryIEIncorrect)
	}
	dynamic := s.GxSessionID != ""
	if (g.config.PolicyPeer != nil || dynamic) && (!g.config.ReportBearerLoss || !dynamic) {
		return reject(teid, gtpv2.CauseServiceNotSupported)
	}
	now := time.Now()
	s.LastCommands = slices.DeleteFunc(s.LastCommands, func(c session.BearerCommand) bool { return !now.Before(c.Until) })
	for _, prior := range s.LastCommands {
		if prior.Peer == peer && prior.Sequence == seq {
			if prior.EBI != ebi {
				return reject(teid, gtpv2.CauseSystemFailure)
			}
			// Already received its final 100. Never replay against a successor EBI.
			return nil
		}
	}
	if len(s.LastCommands) >= session.MaxCommandReceipts {
		return reject(teid, gtpv2.CauseNoResourcesAvailable)
	}
	if c := s.BearerCommand; c != nil {
		if c.EBI != ebi || c.Sequence != seq || c.Peer != peer {
			return reject(teid, gtpv2.CauseSystemFailure)
		}
		if c.Confirmed || !time.Now().Before(c.Until) {
			return nil
		}
	}
	b, exists := s.DedicatedBearers[ebi]
	if !exists || ebi == s.EBI {
		return reject(teid, gtpv2.CauseContextNotFound)
	}
	reporter, reports := g.config.PolicyPeer.(lossReporter)
	if dynamic {
		_, gates := g.plane(s).(lossGate)
		if !reports || !gates || len(b.GxRuleName) == 0 || b.PolicyID != session.GxRuleID(s.GxSessionID, b.GxRuleName) {
			return reject(teid, gtpv2.CauseServiceNotSupported)
		}
	}
	if s.Switch != nil {
		return reject(teid, gtpv2.CauseSystemFailure)
	}
	release, ready := g.admitOwner(s)
	if !ready {
		if s.BearerCommand != nil {
			return nil
		}
		return reject(teid, gtpv2.CauseSystemFailure)
	}
	defer release()
	trigger, err := deleteBearerRequest(s, ebi)
	if err != nil {
		return reject(teid, gtpv2.CauseSystemFailure)
	}
	if s.BearerCommand == nil {
		reserve := func() error {
			var saveErr error
			s, saveErr = g.store.Update(s.ID, s.Revision, func(row *session.Session) error {
				row.BearerCommand = &session.BearerCommand{Dynamic: dynamic, Peer: peer, Sequence: seq, EBI: ebi, UserTEID: b.PGWUser.TEID, Until: time.Now().UTC().Add(g.commandLifetime())}
				return nil
			})
			return saveErr
		}
		if dynamic {
			ready, err = reporter.ReserveBearerLoss(s.GxSessionID, reserve)
			if !ready {
				return nil
			}
		} else {
			err = reserve()
		}
		if err != nil {
			return reject(teid, gtpv2.CauseSystemFailure)
		}
	}
	id := s.ID
	command := *s.BearerCommand
	state.unlock()
	if dynamic {
		g.lossReports.Store(s.ID, command)
		decision := g.decideBearerLoss(ctx, s)
		if decision != LossPending {
			g.lossReports.CompareAndDelete(s.ID, command)
		}
		if decision == LossRefused {
			return reject(teid, gtpv2.CauseRequestRejected)
		}
		if decision != LossApproved {
			g.commandWarning(id, ebi, peer, "awaiting original PCRF decision")
			return nil
		}
		state.relock()
		s, ok = state.refreshActive()
		if !ok || s.BearerCommand == nil || *s.BearerCommand != command {
			return nil
		}
		state.unlock()
	}
	op, cancel := context.WithTimeout(ctx, g.bearerTimeout())
	response, err := g.s5.DoTriggeredDeleteBearer(op, peer, seq, trigger)
	cancel()
	// Once a 99 is attempted, never issue a contradictory 67. The exact
	// command can be retried while its original transaction is still valid.
	if err != nil {
		g.commandWarning(id, ebi, peer, "waiting for original SGW response")
		return nil
	}
	state.relock()
	s, ok = state.refreshActive()
	if !ok || s.BearerCommand == nil || *s.BearerCommand != command {
		return nil
	}
	if parseBearerResponse(response, s.PGWControl.TEID, ebi) != nil {
		if definitiveCommandRefusal(response, s.PGWControl.TEID, ebi) {
			_, err = g.store.Update(s.ID, s.Revision, func(row *session.Session) error {
				if dynamic {
					row.BearerCommand.Until = time.Now().UTC()
				} else {
					g.archiveCommand(row)
				}
				return nil
			})
			if err != nil {
				g.commandWarning(id, ebi, peer, "cannot persist SGW refusal")
			} else {
				g.counters.deleteBearerRejected.Add(1)
				g.counters.rejected.Add(1)
			}
		} else {
			g.commandWarning(id, ebi, peer, "uncorrelated bearer result")
		}
		return nil
	}
	s, err = g.store.Update(s.ID, s.Revision, func(row *session.Session) error { row.BearerCommand.Confirmed = true; return nil })
	if err != nil {
		g.commandWarning(id, ebi, peer, "cannot persist SGW confirmation")
		return nil
	}
	state.unlock()
	pending := commandWithdrawal{Original: *s.BearerCommand}
	g.commandWithdrawals.Store(s.ID, pending)
	if err := g.withdrawCommand(ctx, s.ID, pending); err != nil {
		g.commandWarning(id, ebi, peer, "confirmed bearer withdrawal pending Sxb or durable recovery")
	}
	return nil
}

type commandWithdrawal struct {
	Original session.BearerCommand
	Removed  bool
}

// Caller owns bearerProcedures and worker admission. Do not keep any striped
// state lock while awaiting Sxb. A concurrent linked PDN deletion wins.
func (g *Gateway) withdrawCommand(ctx context.Context, id uint64, work commandWithdrawal) error {
	s, ok := g.store.Find(id)
	if !ok || s.State != session.StateActive || s.BearerCommand == nil || *s.BearerCommand != work.Original {
		g.commandWithdrawals.CompareAndDelete(id, work)
		return nil
	}
	if !work.Removed {
		userSession := userPlaneSession(s)
		op, cancel := g.operationContext(ctx)
		err := g.plane(s).RemoveBearer(op, &userSession, pfcpRuleIDs(s.DedicatedBearers[work.Original.EBI].Rules))
		cancel()
		if err != nil {
			return err
		}
		acknowledged := work
		acknowledged.Removed = true
		g.commandWithdrawals.CompareAndSwap(id, work, acknowledged)
	}
	unlock := g.locks.lock(id)
	defer unlock()
	live, ok := g.store.Find(id)
	if !ok || live.State != session.StateActive || live.BearerCommand == nil || *live.BearerCommand != work.Original {
		return nil
	}
	return g.finishConfirmedCommand(live)
}

func (g *Gateway) runCommandWithdrawals(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		g.commandWithdrawals.Range(func(k, v any) bool {
			if ctx.Err() != nil {
				return false
			}
			id := k.(uint64)
			release := g.bearerProcedures.Lock(id)
			defer release()
			if row, ok := g.store.Find(id); ok {
				free, ready := g.admitOwner(row)
				if ready {
					defer free()
					_ = g.withdrawCommand(ctx, id, v.(commandWithdrawal))
				}
			} else {
				g.commandWithdrawals.CompareAndDelete(id, v)
			}
			return true
		})
	}
}

func (g *Gateway) commandWarning(id uint64, ebi uint8, peer netip.AddrPort, message string) {
	g.emit(Event{Severity: "warning", Procedure: "delete-bearer-command", Peer: peer, Message: fmt.Sprintf("PDN %d EBI %d: %s", id, ebi, message)})
}

func (g *Gateway) commandLifetime() time.Duration {
	return max(2*g.bearerTimeout(), g.config.Transport.ResponseCacheTTL, 2*time.Minute)
}

func (g *Gateway) archiveCommand(row *session.Session) {
	now := time.Now().UTC()
	row.LastCommands = slices.DeleteFunc(row.LastCommands, func(c session.BearerCommand) bool { return !now.Before(c.Until) })
	c := *row.BearerCommand
	c.Until = now.Add(g.commandLifetime())
	row.LastCommands = append(row.LastCommands, c)
	row.BearerCommand = nil
}

func (g *Gateway) finishConfirmedCommand(s session.Session) error {
	c := *s.BearerCommand
	_, err := g.store.Update(s.ID, s.Revision, func(row *session.Session) error {
		delete(row.DedicatedBearers, c.EBI)
		g.archiveCommand(row)
		return nil
	})
	if err == nil {
		g.commandWithdrawals.Delete(s.ID)
		g.ids.release([]uint32{c.UserTEID}, 0)
		g.counters.deleteBearerAccepted.Add(1)
	}
	return err
}

func definitiveCommandRefusal(response gtpv2.Message, teid uint32, ebi uint8) bool {
	if !response.Header.HasTEID || response.Header.TEID != teid {
		return false
	}
	overall, ok := response.Find(gtpv2.IECause, 0)
	cause, err := overall.Cause()
	if !ok || err != nil {
		return false
	}
	if cause.Value >= 64 {
		return true
	}
	groups := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)
	if cause.Value != gtpv2.CauseRequestAccepted || len(groups) != 1 {
		return false
	}
	children, err := groups[0].Children()
	if err != nil {
		return false
	}
	id, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	actual, err := id.EBI()
	if err != nil || actual != ebi {
		return false
	}
	outcome, _ := gtpv2.FindIE(children, gtpv2.IECause, 0)
	cause, err = outcome.Cause()
	return err == nil && cause.Value >= 64
}

const (
	ieBearerFlags       = 97
	ieSecondaryRATUsage = 201
)

func staticCommandEBI(req gtpv2.Message) (uint8, uint8) {
	groups := gtpv2.FindAllIEs(req.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) == 0 {
		return 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(groups) > 1 {
		return 0, gtpv2.CauseServiceNotSupported
	}
	children, err := groups[0].Children()
	if err != nil {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	ids := gtpv2.FindAllIEs(children, gtpv2.IEEBI, 0)
	if len(ids) != 1 {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	id, err := ids[0].EBI()
	if err != nil {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	// IE 97 Bearer Flags can request PS-to-CS SRVCC. Other conditional
	// procedures, including secondary-RAT usage (201), need separate support.
	for _, ie := range children {
		if ie.Type == ieBearerFlags {
			return 0, gtpv2.CauseServiceNotSupported
		}
	}
	for _, ie := range req.IEs {
		if ie.Type == ieSecondaryRATUsage {
			return 0, gtpv2.CauseServiceNotSupported
		}
	}
	return id, 0
}

func deleteCommandFailure(req gtpv2.Message, teid uint32, cause uint8) *gtpv2.Message {
	out := failureResponse(gtpv2.MessageDeleteBearerFailureIndication, teid, cause, 0)
	for _, ctx := range gtpv2.FindAllIEs(req.IEs, gtpv2.IEBearerContext, 0) {
		ies, err := ctx.Children()
		if err != nil {
			continue
		}
		if id, ok := gtpv2.FindIE(ies, gtpv2.IEEBI, 0); ok {
			group, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, gtpv2.NewCauseIE(cause, 0))
			if err == nil {
				out.IEs = append(out.IEs, group)
			}
		}
	}
	return out
}
