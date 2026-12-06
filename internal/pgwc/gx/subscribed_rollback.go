package gx

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// WithPreSubscribedProjection holds the Gx owner through outer publication.
// No boot, compaction, Diameter association, or policy update is started.
func WithPreSubscribedProjection(cfg config.GxPeer, from string, limit int64, maxSessions int, identity []byte, sessions []session.Session, publish func(func(string) error) error) error {
	p, err := openPeer(cfg, from, limit, maxSessions, identity, nil, true)
	if err != nil {
		return errors.New("Gx owner, configuration or journal validation failed")
	}
	defer p.Close()
	if p.amendmentHistory {
		return errors.New("complete outstanding named QoS amendments and cleanly stop the current PGW-C before exporting")
	}
	if p.terminalHistory {
		return errors.New("complete ordinary CCR-T exchanges and reopen or cleanly stop the current PGW-C before projecting older Gx state")
	}
	if err := p.checkRollbackCohort(sessions, time.Now()); err != nil {
		return err
	}
	want := maps.Clone(p.bindings)
	for id, b := range want {
		b.SubscribedReceipts = nil
		want[id] = b
	}
	epoch, records := p.journal.RecoveryCounter(), p.journal.Stats().Records
	return publish(func(to string) error {
		return p.journal.ExportRecovered(to, func(raw []byte) ([]byte, error) {
			var envelope extendedBinding
			if err := json.Unmarshal(raw, &envelope); err != nil {
				return nil, err
			}
			if envelope.Subscribed == nil {
				return raw, nil
			}
			// Base is the original complete predecessor representation, including
			// its CCR number, older RAR receipts, rules and loss/release outcomes.
			return envelope.Subscribed.Base, nil
		}, func(stage string) error {
			check, err := openPeer(cfg, stage, limit, maxSessions, identity, nil, true)
			if err != nil {
				return err
			}
			defer check.Close()
			if check.journal.RecoveryCounter() != epoch ||
				check.journal.Stats().Records != records ||
				!reflect.DeepEqual(want, check.bindings) {
				return errors.New("Gx projection differs from the retained policy, history or epoch")
			}
			return nil
		})
	})
}

func (p *Peer) checkRollbackCohort(sessions []session.Session, now time.Time) error {
	if len(sessions) != len(p.bindings) {
		return errors.New("restore corresponding session and Gx owners and complete all CCR-T before rollback")
	}
	seen := make(map[string]bool, len(sessions))
	for _, s := range sessions {
		b, exists := p.bindings[s.GxSessionID]
		if !exists || seen[b.ID] || b.APN != s.APN || s.State != session.StateActive {
			return errors.New("serving PDN has no matching unique active Gx owner")
		}
		seen[b.ID] = true
		if b.Loss != nil && !p.cfg.ReportBearerLoss || !p.cfg.AsyncRuleReports && ((b.advanced() && b.Loss == nil) || len(b.Receipts) != 0) || b.hasSubscribed() && !p.cfg.UpdateAPNAMBR {
			return errors.New("restore the Gx policy capabilities required by retained bindings")
		}
		if s.DefaultRule.Owner != "" {
			mapped, ok := p.cfg.PredefinedDefaultRules[s.APN]
			if !ok || ruleID(b.ID, []byte(mapped.Name)) != s.DefaultRule.Owner || mapped.QCI != s.QCI || mapped.ARP != s.ARP {
				return errors.New("restore the catalog for active predefined default rules")
			}
		}
		if b.Subscribed != nil || b.Work != nil || len(b.More) != 0 || b.Rate != nil || b.Release != nil ||
			b.Loss != nil && b.Loss.Decision == gateway.LossPending || s.Switch != nil || s.BearerCommand != nil {
			return errors.New("complete pending gateway and Gx policy work before rollback")
		}
		for _, receipt := range b.SubscribedReceipts {
			if receipt.Expires > now.Unix() {
				return errors.New("wait for the Gx subscribed-rate duplicate interval before rollback")
			}
		}
		if !lastRateDecisionAgrees(s, b) {
			return errors.New("the latest retained subscribed-rate decisions do not identify the same transaction")
		}
	}
	return nil
}

// Older receipts may have different lifetimes in the two ledgers. Their
// newest completed G5 command must have the same key and policy decision.
func lastRateDecisionAgrees(s session.Session, b binding) bool {
	if len(s.RecentRateCommands) == 0 || len(b.SubscribedReceipts) == 0 {
		return len(s.RecentRateCommands) == 0 && len(b.SubscribedReceipts) == 0
	}
	cmd := s.RecentRateCommands[len(s.RecentRateCommands)-1]
	receipt := b.SubscribedReceipts[len(b.SubscribedReceipts)-1]
	key, err := subscribedKey(cmd.PolicyKey(s.ID))
	if err != nil || !bytes.Equal(key, receipt.Key) || receipt.Requested != (gateway.APNRate{Uplink: cmd.RequestedUL, Downlink: cmd.RequestedDL}) ||
		receipt.Before != (gateway.APNRate{Uplink: cmd.RetainedUL, Downlink: cmd.RetainedDL}) || receipt.Granted != (gateway.APNRate{Uplink: cmd.GrantedUL, Downlink: cmd.GrantedDL}) {
		return false
	}
	return cmd.Failure == 0 && receipt.Stage == subApplied || cmd.Failure != 0 && (receipt.Stage == subRefused || receipt.Stage == subRestored)
}
