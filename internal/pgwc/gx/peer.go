package gx

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"errors"
	"math"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type binding struct {
	owner              *gateway.DedicatedQoSOwner
	Terminal           *uint32          `json:"-"`
	Subscribed         *subscribedWork  `json:"-"`
	SubscribedReceipts []subscribedWork `json:"-"`
	Loss               *lossWork        `json:",omitempty"`
	ID, APN            string
	Delete             bool         `json:",omitempty"`
	Number             uint32       `json:",omitempty"`
	Rate               *rateWork    `json:",omitempty"`
	Release            *releaseWork `json:",omitempty"`
	Work               *ruleWork    `json:",omitempty"`
	More               []ruleWork   `json:",omitempty"`
	Receipts           []rarReceipt `json:",omitempty"`
	// Report holds the location triggers the PCRF armed in the CCA-I,
	// Reported the location last sent, and Location a report in progress.
	// They make the binding advanced, so only a release that understands
	// them replays it; control rollback drains every binding first.
	Report   uint8         `json:",omitempty"`
	Reported []byte        `json:",omitempty"`
	Location *locationWork `json:",omitempty"`
	// OriginState is the PCRF's Origin-State-Id when this Gx session was
	// established, kept only with gx.pcrf_restart_origin_state (see
	// pcrf_restart.go). Readers that predate it ignore the field; zero is
	// never stale.
	OriginState uint32 `json:",omitempty"`
	// Initial is the report of PCC rules the CCA-I installed that this
	// PCEF could not apply (initial_rules.go). It makes the binding
	// advanced: only a release that understands it replays it.
	Initial *initialRules `json:",omitempty"`
	// RAT and TimeZone are the GTP RAT type and UE time zone the PCRF last
	// heard of, and Access an access-change report in progress (access.go),
	// kept only with gx.report_access_changes. Older readers ignore RAT and
	// TimeZone; Access makes the binding advanced.
	RAT      uint8       `json:",omitempty"`
	TimeZone []byte      `json:",omitempty"`
	Access   *accessWork `json:",omitempty"`
}
type Peer struct {
	countsMu         sync.RWMutex
	bindingCount     int64
	closingCount     int64
	terminalHistory  bool
	amendmentHistory bool
	compactAtClose   bool
	lossWait         map[string]chan struct{}
	transport
	mu            sync.Mutex
	journal       *controlstate.Journal
	bindings      map[string]binding
	closing       map[string]bool
	jobs          map[string]bool   // false while waiting, true while processing
	locations     map[string][]byte // staged location reports, see ReportLocation
	setRate       func(context.Context, uint64, string, gateway.APNRate, bool) gateway.APNRateResult
	releasePDN    func(context.Context, uint64, string) error
	validate      ruleInspector
	amend         func(context.Context, string, string, gateway.DedicatedQoSOwner, gateway.DedicatedBearerQoS) (session.Bearer, error)
	lookup        func(string) (session.Session, bool)
	releases      int
	extended      int
	snapshotBytes int64
	limit         int
	wake          chan struct{}

	restart             restartState
	initialRuleFailures atomic.Uint64
	accessReports       atomic.Uint64
	stagedAccess        map[string]accessChange // guarded by mu
	lost                map[string]bool         // Gx sessions the PCRF lost, guarded by mu
	authorizing         map[string]bool         // bindings between intent and CCA-I, guarded by mu
	releaseLostPDN      func(context.Context, uint64, string) error
}

// Open compares the durable Gx intent journal with the serving PGW session WAL.
// A crash before Create Session commits, or after a bearer is deleted, leaves
// a termination to replay for the exact Diameter session, without storing IMSIs.
func Open(cfg config.GxPeer, path string, maxBytes int64, maxSessions int, identity []byte, active []session.Session) (*Peer, error) {
	return openPeer(cfg, path, maxBytes, maxSessions, identity, active, false)
}

func openPeer(cfg config.GxPeer, path string, maxBytes int64, maxSessions int, identity []byte, active []session.Session, strict bool) (*Peer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Peer{lossWait: make(map[string]chan struct{}), transport: transport{cfg: cfg, pending: make(map[uint32]pending), rules: make(chan struct{}, 32)}, bindings: make(map[string]binding), closing: make(map[string]bool), jobs: make(map[string]bool), limit: 2*maxSessions + 32, wake: make(chan struct{}, 1),
		lost: make(map[string]bool), authorizing: make(map[string]bool)}
	p.transport.observe = p.observeOriginState
	var extendedHistory, batchHistory, releaseHistory, rateHistory, lossHistory, subscribedHistory bool
	j, err := controlstate.OpenReplay(controlstate.Config{Path: path, Magic: "LSNPCEF1", Identity: identity, MaxBytes: maxBytes, MaxRecordBytes: 32 << 10, ExistingOnly: strict, StrictTail: strict}, func(_ uint64, raw []byte) error {
		r, advanced, err := readBinding(raw)
		p.amendmentHistory = p.amendmentHistory || r.owner != nil
		p.terminalHistory = p.terminalHistory || r.Terminal != nil
		extendedHistory = extendedHistory || advanced
		batchHistory = batchHistory || len(r.More) != 0
		releaseHistory = releaseHistory || r.Release != nil
		rateHistory = rateHistory || r.Rate != nil
		lossHistory = lossHistory || r.Loss != nil
		subscribedHistory = subscribedHistory || r.hasSubscribed()
		if err != nil {
			return err
		}
		if !validID(cfg.OriginHost, r.ID) || r.APN == "" || len(r.APN) > 100 {
			return errors.New("gx: invalid journal entry")
		}
		old, exists := p.bindings[r.ID]
		if r.Terminal != nil && exists && (r.Number != old.Number || r.Delete && old.Terminal == nil) {
			return errors.New("gx: ordinary terminal request has no corresponding policy generation")
		}
		if exists && old.Terminal != nil && (r.Terminal == nil || *old.Terminal != *r.Terminal || old.Number != r.Number || !r.Delete) {
			return errors.New("gx: ordinary terminal transaction changed")
		}
		if exists && old.APN != r.APN {
			return errors.New("gx: policy binding changed APN")
		}
		if r.Delete {
			if !exists {
				return errors.New("gx: unmatched journal release")
			}
			delete(p.bindings, r.ID)
		} else {
			if exists && (!advanced || r.Number < old.Number) {
				return errors.New("gx: invalid policy binding transition")
			}
			p.bindings[r.ID] = r
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.journal = j
	if strict {
		return p, nil
	}
	var pendingBatch, pendingRelease, pendingRate, pendingLoss, pendingSubscribed, otherAdvanced bool
	for id, r := range p.bindings {
		pendingBatch = pendingBatch || len(r.More) != 0
		pendingSubscribed = pendingSubscribed || r.hasSubscribed()
		pendingLoss = pendingLoss || r.Loss != nil
		otherAdvanced = otherAdvanced || (r.advanced() && r.Loss == nil) || len(r.Receipts) != 0
		pendingRate = pendingRate || r.Rate != nil
		if r.Release != nil {
			p.releases++
			pendingRelease = true
		}
		p.closing[id] = true
		if r.advanced() {
			p.extended++
		}
		if r.Work != nil || r.Rate != nil || r.Release != nil && r.Release.Expires == 0 || r.Loss != nil && r.Loss.Decision == gateway.LossPending || r.Location != nil || r.Initial != nil || r.Access != nil {
			p.jobs[id] = false
		}
		raw, _ := r.encode()
		p.snapshotBytes += controlstate.DataFrameBytes(len(raw))
	}
	for _, s := range active {
		if s.DefaultRule.Owner != "" {
			mapped, ok := cfg.PredefinedDefaultRules[s.APN]
			if !ok || ruleID(s.GxSessionID, []byte(mapped.Name)) != s.DefaultRule.Owner || mapped.QCI != s.QCI || mapped.ARP != s.ARP {
				j.Close()
				return nil, errors.New("gx: restore the catalog for active predefined default rules")
			}
		}
		if r, ok := p.bindings[s.GxSessionID]; !ok || r.APN != s.APN || !p.closing[s.GxSessionID] || r.Terminal != nil || r.Release != nil && r.Release.Sent {
			j.Close()
			return nil, errors.New("gx: serving session has no unique durable policy binding")
		}
		delete(p.closing, s.GxSessionID)
	}
	if !cfg.UpdateAPNAMBR && (pendingRate || pendingSubscribed) {
		j.Close()
		return nil, errors.New("gx: drain APN-AMBR work before disabling update_apn_ambr")
	}
	if !cfg.SessionRelease && pendingRelease {
		j.Close()
		return nil, errors.New("gx: drain session releases and duplicate receipts before disabling session_release")
	}
	if !cfg.ReportBearerLoss && pendingLoss {
		j.Close()
		return nil, errors.New("gx: drain resource-loss IP-CAN sessions before disabling report_bearer_loss")
	}
	if !cfg.AsyncRuleReports && otherAdvanced {
		j.Close()
		return nil, errors.New("gx: drain sessions with asynchronous rule progress before disabling reports")
	}
	// Old single-rule readers must refuse a live batch. When all batches
	// finish, compact at open so the previous release can resume single jobs.
	if p.amendmentHistory && !p.hasAmendments() || p.terminalHistory && !p.hasTerminal() || extendedHistory && p.extended == 0 || batchHistory && !pendingBatch || releaseHistory && !pendingRelease || rateHistory && !pendingRate || lossHistory && !pendingLoss || subscribedHistory && !pendingSubscribed {
		records, err := p.snapshot()
		if err != nil {
			j.Close()
			return nil, err
		}
		if err := j.CompactRecovered(records); err != nil {
			j.Close()
			return nil, err
		}
	}
	p.amendmentHistory = p.hasAmendments()
	p.terminalHistory = p.hasTerminal()
	if err = j.Start(); err != nil {
		j.Close()
		return nil, err
	}
	p.publishBindingCounts()
	p.compactAtClose = true
	return p, nil
}

func validID(host, id string) bool {
	suffix, found := strings.CutPrefix(id, host+";")
	if !found || len(suffix) != 32 {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}

func (p *Peer) snapshot() ([][]byte, error) {
	records := make([][]byte, 0, len(p.bindings))
	for _, live := range p.bindings {
		raw, err := live.encode()
		if err != nil {
			return nil, err
		}
		records = append(records, raw)
	}
	return records, nil
}

func (p *Peer) compact() error {
	records, err := p.snapshot()
	if err != nil {
		return err
	}
	if err := p.journal.Compact(records); err != nil {
		return err
	}
	p.amendmentHistory = p.hasAmendments()
	p.terminalHistory = p.hasTerminal()
	return nil
}

func (p *Peer) write(r binding) error {
	raw, err := r.encode()
	if err != nil {
		return err
	}
	if p.journal.NeedsCompaction(p.snapshotBytes, len(raw)) {
		if err = p.compact(); err != nil {
			return err
		}
	}
	if err = p.journal.Append(raw); err != nil {
		return err
	}
	p.amendmentHistory = p.amendmentHistory || r.owner != nil
	p.terminalHistory = p.terminalHistory || r.Terminal != nil
	old, exists := p.bindings[r.ID]
	if exists {
		prior, _ := old.encode()
		p.snapshotBytes -= controlstate.DataFrameBytes(len(prior))
		if old.Release != nil {
			p.releases--
		}
		if old.advanced() {
			p.extended--
		}
	}
	if r.Delete {
		delete(p.bindings, r.ID)
		delete(p.closing, r.ID)
		p.forgetLostLocked(r.ID)
		p.publishBindingCounts()
		delete(p.jobs, r.ID)
		// With the final extended session closed, remove history the old
		// binary cannot interpret. Its fixed CCR-T #1 is safe again.
		if old.Release != nil && p.releases == 0 || old.advanced() && p.extended == 0 {
			return p.compact()
		}
	} else {
		p.bindings[r.ID] = r
		if !exists {
			p.publishBindingCounts()
		}
		if r.Release != nil {
			p.releases++
		}
		p.snapshotBytes += controlstate.DataFrameBytes(len(raw))
		if r.advanced() {
			p.extended++
		}
	}
	return nil
}

func (p *Peer) Authorize(ctx context.Context, r gateway.PolicyRequest) (gateway.PolicyGrant, error) {
	var none gateway.PolicyGrant
	if r.APNAMBRUplinkBPS > uint64(math.MaxUint32)*1000 || r.APNAMBRDownlinkBPS > uint64(math.MaxUint32)*1000 ||
		r.APNAMBRUplinkBPS%1000 != 0 || r.APNAMBRDownlinkBPS%1000 != 0 {
		return none, errors.New("gx: retained APN-AMBR cannot be represented")
	}
	if !isIMSI(r.IMSI) || r.APN == "" || len(r.APN) > 100 || r.IPv4.IsValid() && (!r.IPv4.Is4() || r.IPv4.IsUnspecified() || r.IPv4.IsMulticast()) ||
		r.IPv6.IsValid() && !usablePrefix(r.IPv6) || r.IPv4 == (netip.Addr{}) && !r.IPv6.IsValid() {
		return none, errors.New("gx: invalid subscriber or assigned addresses")
	}
	p.transport.mu.Lock()
	ready := p.conn != nil
	p.transport.mu.Unlock()
	if !ready {
		return none, p.initialFailure(errors.New("gx: PCRF unavailable"), nil)
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return none, err
	}
	id := p.cfg.OriginHost + ";" + hex.EncodeToString(random[:])
	p.mu.Lock()
	if len(p.bindings) >= p.limit {
		p.mu.Unlock()
		return none, p.initialFailure(errors.New("gx: policy session capacity reached"), nil)
	}
	if _, exists := p.bindings[id]; exists {
		p.mu.Unlock()
		return none, errors.New("gx: duplicate policy identifier")
	}
	intent := binding{ID: id, APN: r.APN, OriginState: p.stampOriginState()}
	if p.cfg.ReportAccessChanges {
		// The RAT and time zone the CCR-I tells the PCRF; later reports
		// send only changes from these (access.go).
		intent.RAT, intent.TimeZone = r.Access.RAT, r.Access.TimeZone
	}
	err := p.write(intent)
	if err == nil {
		p.authorizing[id] = true
	}
	p.mu.Unlock()
	if err != nil {
		return none, err
	}
	defer func() { p.mu.Lock(); delete(p.authorizing, id); p.mu.Unlock() }()
	reply, err := p.exchange(ctx, initialCredit(p.cfg, id, r))
	if err != nil {
		p.Release(id)
		return none, p.initialFailure(err, nil)
	}
	grant, err := grantFor(reply, id, r, p.cfg)
	if err == nil {
		err = p.restamp(id, reply)
	}
	if err == nil {
		err = p.recordInitialRules(id, reply)
	}
	if err == nil {
		bits, _, _ := locationTriggers(reply.AVP)
		if armed := bits & enabledTriggers(p.cfg); armed&accessMask != 0 || grant.LocationReporting != 0 {
			err = p.armLocation(id, armed)
		}
	}
	if err == nil {
		return grant, nil
	}
	p.Release(id)
	return none, p.initialFailure(err, reply)
}

func (p *Peer) Release(id string) {
	p.mu.Lock()
	if _, exists := p.bindings[id]; exists && !p.closing[id] {
		p.closing[id] = true
		p.publishBindingCounts()
	}
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Peer) drain(ctx context.Context) {
	p.mu.Lock()
	closing := make([]string, 0, len(p.closing))
	for id := range p.closing {
		if _, busy := p.jobs[id]; !busy {
			b := p.bindings[id]
			if b.Release != nil {
				if b.Release.Expires > 0 && b.Release.Expires <= time.Now().Unix() {
					b.Delete = true
					_ = p.write(b)
				}
				continue
			}
			closing = append(closing, id)
		}
	}
	p.mu.Unlock()
	for _, id := range closing {
		if ctx.Err() != nil || !p.sendOrdinaryTermination(ctx, id) {
			return
		}
	}
}

func (p *Peer) Run(ctx context.Context, handler RuleHandler) error {
	if handler == nil {
		return errors.New("gx: missing bearer policy handler")
	}
	if p.cfg.ReportBearerLoss && p.lookup == nil {
		return errors.New("gx: resource-loss reports require a serving lookup")
	}
	if p.cfg.AsyncRuleReports && (p.validate == nil || p.lookup == nil) {
		return errors.New("gx: asynchronous rules require session lookup and validation")
	}
	if p.cfg.UpdateAPNAMBR && p.setRate == nil {
		return errors.New("gx: update_apn_ambr requires a PDN rate handler")
	}
	if p.cfg.SessionRelease && p.releasePDN == nil {
		return errors.New("gx: session_release requires a PDN release handler")
	}
	if p.cfg.PCRFRestart == pcrfRestartRelease && (p.releaseLostPDN == nil || p.lookup == nil) {
		return errors.New("gx: pcrf_restart release requires a PDN release handler and session lookup")
	}
	p.handler = handler
	p.queue = p.queueRAR
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); p.transport.run(ctx) }()
	defer wg.Wait()
	if p.cfg.SessionRelease || p.cfg.UpdateAPNAMBR || p.cfg.ReportBearerLoss {
		p.signal()
	}
	if p.cfg.PCRFRestart == pcrfRestartRelease {
		wg.Add(1)
		go func() { defer wg.Done(); p.runRestartReleases(ctx) }()
	}
	timer := time.NewTicker(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.wake:
		case <-timer.C:
		}
		p.checkOriginState()
		p.processJobs(ctx, &wg)
		p.drain(ctx)
	}
}

func (p *Peer) RunRules(ctx context.Context, control *gateway.Gateway, lookup func(string) (session.Session, bool)) error {
	p.setRate = control.SetPolicyAPNRate
	p.releasePDN = control.ReleasePolicyPDN
	p.releaseLostPDN = control.ReleaseForPolicyRestart
	p.mu.Lock()
	p.lookup = lookup
	p.mu.Unlock()
	p.validate = inspectRule(control, lookup, validateQueuedRule)
	p.amend = control.AmendOwnedDedicatedQoS
	if p.cfg.AsyncRuleReports {
		return p.Run(ctx, ruleHandler(control, lookup, applyQueuedRule))
	}
	return p.Run(ctx, NewRuleHandler(control, lookup))
}

func (p *Peer) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var err error
	// A normal shutdown makes completed history readable by the preceding
	// binary without rewriting the active population on every ordinary detach.
	// A stopped export reader must never compact its source.
	if p.compactAtClose && (p.amendmentHistory && !p.hasAmendments() || p.terminalHistory && !p.hasTerminal()) {
		err = p.compact()
	}
	return errors.Join(err, p.journal.Close())
}

func Lookup(store *session.Store) func(string) (session.Session, bool) {
	return store.FindByGxSessionID
}

// publishBindingCounts runs during single-threaded replay or with mu held.
func (p *Peer) publishBindingCounts() {
	p.countsMu.Lock()
	p.bindingCount = int64(len(p.bindings))
	p.closingCount = int64(len(p.closing))
	p.countsMu.Unlock()
}

// BindingCounts includes live policy sessions, unconfirmed closes and retained
// release receipts. Scraping must not wait for journal I/O on the control path.
func (p *Peer) BindingCounts() (total, closing int64) {
	p.countsMu.RLock()
	defer p.countsMu.RUnlock()
	return p.bindingCount, p.closingCount
}

func (p *Peer) Ready() bool {
	p.transport.mu.Lock()
	defer p.transport.mu.Unlock()
	return p.conn != nil
}

// ExportDrainedPolicy checks normal binding transitions without dialling a
// peer, starting a Gx owner or modifying the source ledger.
func ExportDrainedPolicy(cfg config.GxPeer, from, to string, limit int64, maxSessions int, source, target []byte) (result error) {
	p, err := openPeer(cfg, from, limit, maxSessions, source, nil, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, p.Close()) }()
	if len(p.bindings) != 0 {
		return errors.New("complete outstanding Gx bindings, terminations and receipts before control rollback")
	}
	return p.journal.WriteRollbackJournal(to, target, nil)
}
