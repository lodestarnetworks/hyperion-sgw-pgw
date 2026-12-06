package gy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/diameter"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// QuotaURRBase numbers the PFCP URRs that carry Gy quotas: rating group
// index i uses QuotaURRBase+i, apart from the per-bearer telemetry URRs.
const QuotaURRBase = charging.QuotaURRBase

// RFC 4006 section 9.1 and TS 32.299 clause 7.1 result codes this client acts on.
const (
	resultSuccess          = 2001
	resultLimitedSuccess   = 2002
	resultNotApplicable    = 4011 // DIAMETER_CREDIT_CONTROL_NOT_APPLICABLE
	resultCreditLimit      = 4012 // DIAMETER_CREDIT_LIMIT_REACHED
	resultUnknownSession   = 5002
	terminationLogout      = 1 // DIAMETER_LOGOUT (RFC 6733 section 8.15)
	terminationNotProvided = 2 // DIAMETER_SERVICE_NOT_PROVIDED
	terminationAdmin       = 4 // DIAMETER_ADMINISTRATIVE
	terminationLinkBroken  = 5 // DIAMETER_LINK_BROKEN
)

// ErrCreditDenied is the OCS's refusal of credit for a new PDN.
var ErrCreditDenied = errors.New("gy: OCS denied credit")

// RatingGroupConfig is one rating group charged on an APN.
type RatingGroupConfig struct {
	RatingGroup       uint32
	ServiceIdentifier uint32
	// Requested is the Requested-Service-Unit; empty lets the OCS choose.
	Requested Units
}

// Config configures the client.
type Config struct {
	OriginHost, OriginRealm string
	// Peers are the OCS endpoints, preferred first (RFC 4006 section 5.5
	// failover goes to the next).
	Peers          []diameter.Config
	ServiceContext string
	// RatingGroups lists the rating groups of each online-charged APN.
	RatingGroups map[string][]RatingGroupConfig
	// Tx bounds each request (RFC 4006 section 13), 10 s by default.
	Tx time.Duration
	// FailureHandling applies until the OCS sends its own.
	FailureHandling FailureHandling
	// QueryTimeout bounds the wait for an immediate usage report.
	QueryTimeout time.Duration
	// TerminationRetry spaces CCR-T retries; TerminationAttempts bounds them.
	TerminationRetry    time.Duration
	TerminationAttempts int
	Workers             int
	// TickInterval paces the timer scan; one second by default.
	TickInterval    time.Duration
	JournalPath     string
	JournalIdentity []byte
	JournalMaxBytes int64
	Now             func() time.Time
}

// Control lets the client act on a PDN connection; the PGW-C implements it.
// None of the calls may hold PDN locks across the Diameter exchange.
type Control interface {
	// ApplyQuota installs grants in the PGW-U URRs of a PDN (PFCP Update URR).
	ApplyQuota(ctx context.Context, cpSEID uint64, quotas []Quota) error
	// QueryUsage asks the PGW-U for the URRs' usage now; the reports return
	// through Client.Usage.
	QueryUsage(ctx context.Context, cpSEID uint64, urrIDs []uint32) error
	// ReleasePDN ends the PDN connection; Client.Released follows.
	ReleasePDN(ctx context.Context, cpSEID uint64) error
}

// Quota is the grant passed directly to PFCP in a Create or Update URR.
type Quota = charging.Quota

// InitiateRequest opens online charging for a new PDN connection.
type InitiateRequest struct {
	CPSEID     uint64
	Subscriber Subscriber
	Access     Access
}

// InitiateResult says how to build the PDN's quota URRs.
type InitiateResult struct {
	// Charged is false when the APN is not online charged or the OCS
	// answered that credit control does not apply.
	Charged bool
	// Uncontrolled: the OCS did not answer and failure handling is CONTINUE;
	// the PDN proceeds without quotas.
	Uncontrolled bool
	Quotas       []Quota
}

// LivePDN identifies a PDN connection that survived a restart.
type LivePDN struct {
	CPSEID     uint64
	ChargingID uint32
	APN        string
}

// Stats are cumulative counters and gauges for /metrics.
type Stats struct {
	Sessions, Uncontrolled, Terminating      int64
	Requests, Answers, Failures, Failovers   [4]uint64 // by CC-Request-Type
	Denied, NotApplicable, ContinueFailures  uint64
	QuotaExhausted, Thresholds, ValidityEnds uint64
	FinalUnits, Restricted, ReAuths, Aborts  uint64
	TerminationsDropped, ApplyFailures       uint64
	PeersReady                               int
}

type group struct {
	RatingGroup  uint32          `json:"rg"`
	Service      uint32          `json:"si,omitempty"`
	URRID        uint32          `json:"urr"`
	Grant        Grant           `json:"grant"`
	ValidUntil   int64           `json:"valid_until,omitempty"`
	Used         Usage           `json:"used"`
	Reason       ReportingReason `json:"reason,omitempty"`
	Update       bool            `json:"update,omitempty"`
	QueryUntil   int64           `json:"query_until,omitempty"`
	Blocked      bool            `json:"blocked,omitempty"`
	Free         bool            `json:"free,omitempty"`
	FinalReached bool            `json:"final_reached,omitempty"`
	requested    Units
}

type pendingRequest struct {
	Kind   uint32 `json:"kind"`
	Number uint32 `json:"number"`
	// Sent is journaled before the first transmission: a later attempt with
	// the same number is a retransmission (RFC 4006 section 5.1, T flag).
	Sent bool `json:"sent,omitempty"`
	// Reported is the usage each rating group reports in this request.
	Reported map[uint32]Usage `json:"reported,omitempty"`
}

const (
	stateInitial      = "initial"
	stateActive       = "active"
	stateUncontrolled = "uncontrolled"
	stateTerminating  = "terminating"
)

type session struct {
	ID           string           `json:"id"`
	CPSEID       uint64           `json:"cp_seid"`
	ChargingID   uint32           `json:"charging_id"`
	APN          string           `json:"apn"`
	Peer         int              `json:"peer"`
	Number       uint32           `json:"number"`
	State        string           `json:"state"`
	Committed    bool             `json:"committed,omitempty"`
	Acknowledged bool             `json:"acknowledged,omitempty"`
	Handling     *FailureHandling `json:"handling,omitempty"`
	Groups       []*group         `json:"groups"`
	Pending      *pendingRequest  `json:"pending,omitempty"`
	Cause        uint32           `json:"cause,omitempty"`
	Attempts     int              `json:"attempts,omitempty"`
	NextAttempt  int64            `json:"next_attempt,omitempty"`
	Release      bool             `json:"release,omitempty"`

	busy     bool
	queued   bool
	applying bool // a quota update has an unconfirmed PFCP outcome
}

type journalRecord struct {
	Version uint8    `json:"v"`
	Op      string   `json:"op"`
	ID      string   `json:"id,omitempty"`
	Session *session `json:"s,omitempty"`
}

// Client is the Gy credit-control client of one PGW-C.
type Client struct {
	cfg        Config
	control    Control
	transports []*diameter.Transport

	mu            sync.Mutex
	journal       *controlstate.Journal
	snapshotBytes int64
	sessions      map[string]*session
	byCPSEID      map[uint64]*session
	ready         map[string]struct{}
	wake          chan struct{}

	requests, answers, failures, failovers [4]atomic.Uint64
	denied, notApplicable, continueFails   atomic.Uint64
	exhausted, thresholds, validityEnds    atomic.Uint64
	finalUnits, restricted, reauths        atomic.Uint64
	aborts, termDropped, applyFailures     atomic.Uint64
}

// Open replays the journal and reconciles it with the PDNs that survived a
// restart: credit sessions without a live PDN are terminated with CCR-T.
func Open(cfg Config, control Control, live []LivePDN) (*Client, error) {
	if len(cfg.Peers) == 0 || control == nil {
		return nil, errors.New("gy: at least one OCS peer and a PDN control are required")
	}
	if cfg.ServiceContext == "" {
		cfg.ServiceContext = DefaultServiceContext
	}
	if cfg.Tx <= 0 {
		cfg.Tx = 10 * time.Second
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 5 * time.Second
	}
	if cfg.TerminationRetry <= 0 {
		cfg.TerminationRetry = 30 * time.Second
	}
	if cfg.TerminationAttempts <= 0 {
		cfg.TerminationAttempts = 120
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 16
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg, control: control, sessions: make(map[string]*session), byCPSEID: make(map[uint64]*session),
		ready: make(map[string]struct{}), wake: make(chan struct{}, 1)}
	for _, peer := range cfg.Peers {
		peer.ApplicationID, peer.VendorSpecific = ApplicationID, false
		peer.OriginHost, peer.OriginRealm = cfg.OriginHost, cfg.OriginRealm
		if peer.ProductName == "" {
			peer.ProductName = "Hyperion PGW-C"
		}
		var t *diameter.Transport
		t = diameter.New(peer, map[uint32]diameter.Handler{
			diam.ReAuth:       func(conn diam.Conn, m *diam.Message) { c.reauth(t, conn, m) },
			diam.AbortSession: func(conn diam.Conn, m *diam.Message) { c.abort(t, conn, m) },
		})
		c.transports = append(c.transports, t)
	}
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: cfg.JournalPath, Magic: "LSNGYCC1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes, MaxRecordBytes: 64 << 10,
	}, func(_ uint64, raw []byte) error {
		r, err := decodeRecord(raw)
		if err != nil {
			return err
		}
		switch r.Op {
		case "put":
			if r.Session == nil || r.Session.ID == "" || r.Session.CPSEID == 0 {
				return errors.New("gy: invalid journal session")
			}
			c.sessions[r.Session.ID] = r.Session
		case "del":
			delete(c.sessions, r.ID)
		default:
			return fmt.Errorf("gy: unknown journal record %q", r.Op)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.journal = journal
	alive := make(map[uint64]LivePDN, len(live))
	for _, pdn := range live {
		alive[pdn.CPSEID] = pdn
	}
	for id, s := range c.sessions {
		for _, g := range s.Groups {
			g.requested = c.requested(s.APN, g.RatingGroup)
		}
		raw, _ := encodePut(s)
		c.snapshotBytes += controlstate.DataFrameBytes(len(raw))
		// The PDN surviving the restart is the evidence that it was created
		// with this session's quotas, even if Commit was not journaled.
		pdn, ok := alive[s.CPSEID]
		if s.State != stateTerminating {
			if !ok || pdn.ChargingID != s.ChargingID || pdn.APN != s.APN || s.State == stateInitial && !s.Acknowledged {
				s.State, s.Cause = stateTerminating, terminationLinkBroken
			} else {
				s.Committed = true
			}
		}
		if s.State != stateTerminating {
			if previous, duplicate := c.byCPSEID[s.CPSEID]; duplicate {
				return nil, fmt.Errorf("gy: credit sessions %s and %s share a PDN", previous.ID, id)
			}
			c.byCPSEID[s.CPSEID] = s
		}
		c.ready[id] = struct{}{}
	}
	if err := journal.Start(); err != nil {
		_ = journal.Close()
		return nil, err
	}
	return c, nil
}

func decodeRecord(raw []byte) (journalRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var r journalRecord
	if err := decoder.Decode(&r); err != nil {
		return journalRecord{}, err
	}
	if r.Version != 1 {
		return journalRecord{}, fmt.Errorf("gy: unsupported journal version %d", r.Version)
	}
	return r, nil
}

func (c *Client) requested(apn string, rg uint32) Units {
	for _, configured := range c.cfg.RatingGroups[apn] {
		if configured.RatingGroup == rg {
			return configured.Requested
		}
	}
	return Units{}
}

// Charged reports whether an APN is online charged.
func (c *Client) Charged(apn string) bool { return len(c.cfg.RatingGroups[apn]) != 0 }

// Reuse the existing durable Release intent while PFCP grant installation is
// in flight. A crash after the worker spends the grant but before it answers
// must release the surviving PDN instead of restarting that allowance.
func encodePut(s *session) ([]byte, error) {
	snapshot := *s
	snapshot.Release = snapshot.Release || s.applying
	return json.Marshal(journalRecord{Version: 1, Op: "put", Session: &snapshot})
}

// write journals the session (c.mu held).
func (c *Client) writeLocked(s *session) error {
	raw, err := encodePut(s)
	if err != nil {
		return err
	}
	if c.journal.NeedsCompaction(c.snapshotBytes, len(raw)) {
		records := make([][]byte, 0, len(c.sessions))
		var total int64
		for _, live := range c.sessions {
			encoded, err := encodePut(live)
			if err != nil {
				return err
			}
			records = append(records, encoded)
			total += controlstate.DataFrameBytes(len(encoded))
		}
		if err := c.journal.Compact(records); err != nil {
			return err
		}
		c.snapshotBytes = total
	}
	if err := c.journal.Append(raw); err != nil {
		return err
	}
	c.snapshotBytes += controlstate.DataFrameBytes(len(raw))
	return nil
}

func (c *Client) deleteLocked(s *session) error {
	raw, _ := json.Marshal(journalRecord{Version: 1, Op: "del", ID: s.ID})
	if err := c.journal.Append(raw); err != nil {
		return err
	}
	delete(c.sessions, s.ID)
	if c.byCPSEID[s.CPSEID] == s {
		delete(c.byCPSEID, s.CPSEID)
	}
	encoded, _ := encodePut(s)
	c.snapshotBytes -= controlstate.DataFrameBytes(len(encoded))
	return nil
}

// Run keeps the OCS associations and processes credit-control work until
// ctx ends.
func (c *Client) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range c.transports {
		wg.Add(1)
		go func() { defer wg.Done(); t.Run(ctx) }()
	}
	for range c.cfg.Workers {
		wg.Add(1)
		go func() { defer wg.Done(); c.worker(ctx) }()
	}
	ticker := time.NewTicker(c.cfg.TickInterval)
	defer ticker.Stop()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.tick()
		}
	}
}

// tick queues sessions whose timers ran out.
func (c *Client) tick() {
	now := c.cfg.Now().UnixNano()
	c.mu.Lock()
	for id, s := range c.sessions {
		if s.busy {
			continue
		}
		due := (s.State == stateTerminating || s.Release) && s.NextAttempt <= now || s.Pending != nil
		for _, g := range s.Groups {
			due = due || g.Update || g.ValidUntil != 0 && g.ValidUntil <= now || g.QueryUntil != 0 && g.QueryUntil <= now
		}
		if due {
			c.ready[id] = struct{}{}
		}
	}
	c.mu.Unlock()
	c.signal()
}

func (c *Client) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) enqueueLocked(s *session) {
	c.ready[s.ID] = struct{}{}
}

func (c *Client) worker(ctx context.Context) {
	for {
		c.mu.Lock()
		var next *session
		for id := range c.ready {
			delete(c.ready, id)
			if s := c.sessions[id]; s != nil && !s.busy {
				next = s
				break
			}
		}
		more := len(c.ready) != 0
		c.mu.Unlock()
		if next == nil {
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			}
			continue
		}
		if more {
			c.signal()
		}
		c.process(ctx, next)
	}
}

func newSessionID(host string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	// RFC 6733 section 8.8: <DiameterIdentity>;<high 32 bits>;<low 32 bits>[;<optional>].
	encoded := hex.EncodeToString(random[:])
	return host + ";" + encoded[:8] + ";" + encoded[8:16] + ";" + encoded[16:], nil
}

// Initiate sends the CCR-I for a new PDN connection before its user-plane
// rules exist (TS 32.251 clause 5.2.2.1), so no traffic flows unrated.
func (c *Client) Initiate(ctx context.Context, request InitiateRequest) (InitiateResult, error) {
	configured := c.cfg.RatingGroups[request.Access.APN]
	if len(configured) == 0 {
		return InitiateResult{}, nil
	}
	id, err := newSessionID(c.cfg.OriginHost)
	if err != nil {
		return InitiateResult{}, err
	}
	s := &session{ID: id, CPSEID: request.CPSEID, ChargingID: request.Access.ChargingID, APN: request.Access.APN, State: stateInitial,
		Pending: &pendingRequest{Kind: requestInitial, Number: 0, Sent: true}}
	groups := make([]RatingGroupRequest, 0, len(configured))
	for index, rg := range configured {
		s.Groups = append(s.Groups, &group{RatingGroup: rg.RatingGroup, Service: rg.ServiceIdentifier, URRID: QuotaURRBase + uint32(index), requested: rg.Requested})
		groups = append(groups, RatingGroupRequest{RatingGroup: rg.RatingGroup, ServiceIdentifier: rg.ServiceIdentifier, Requested: rg.Requested})
	}
	c.mu.Lock()
	if _, exists := c.byCPSEID[request.CPSEID]; exists {
		c.mu.Unlock()
		return InitiateResult{}, errors.New("gy: the PDN already has a credit session")
	}
	// Journal the intent first: a crash after the CCR-I leaves a CCR-T.
	s.busy = true
	if err := c.writeLocked(s); err != nil {
		c.mu.Unlock()
		return InitiateResult{}, err
	}
	c.sessions[s.ID] = s
	c.byCPSEID[s.CPSEID] = s
	c.mu.Unlock()

	answer, peer, err := c.exchange(ctx, s, requestInitial, 0, false, func(index int) *diam.Message {
		return c.origin(index).initialRequest(s.ID, request.Subscriber, request.Access, groups)
	})
	c.mu.Lock()
	defer func() {
		s.busy = false
		c.mu.Unlock()
		c.signal()
	}()
	if err != nil {
		// RFC 4006 section 5.7: no answer within Tx, per the configured
		// Credit-Control-Failure-Handling.
		if c.cfg.FailureHandling == FailureContinue {
			c.continueFails.Add(1)
			s.State, s.Pending, s.Committed = stateUncontrolled, nil, false
			if werr := c.writeLocked(s); werr != nil {
				_ = c.deleteLocked(s)
				return InitiateResult{}, werr
			}
			return InitiateResult{Charged: true, Uncontrolled: true}, nil
		}
		_ = c.deleteLocked(s)
		return InitiateResult{}, fmt.Errorf("gy: CCR-I failed: %w", err)
	}
	s.Peer, s.Pending, s.Acknowledged = peer, nil, true
	if answer.FailureHandling != nil {
		s.Handling = answer.FailureHandling
	}
	switch {
	case answer.ResultVendor == 0 && answer.ResultCode == resultNotApplicable:
		// RFC 4006 section 9.1: this subscriber is not online charged.
		c.notApplicable.Add(1)
		_ = c.deleteLocked(s)
		return InitiateResult{}, nil
	case answer.ResultVendor != 0 || answer.ResultCode != resultSuccess && answer.ResultCode != resultLimitedSuccess:
		c.denied.Add(1)
		_ = c.deleteLocked(s)
		return InitiateResult{}, fmt.Errorf("%w (result %d)", ErrCreditDenied, answer.ResultCode)
	}
	c.applyGrants(s, answer.Grants, nil)
	if c.allBlocked(s) {
		c.denied.Add(1)
		_ = c.deleteLocked(s)
		return InitiateResult{}, fmt.Errorf("%w: no units granted", ErrCreditDenied)
	}
	s.State = stateActive
	if err := c.writeLocked(s); err != nil {
		_ = c.deleteLocked(s)
		return InitiateResult{}, err
	}
	return InitiateResult{Charged: true, Quotas: c.quotas(s, nil)}, nil
}

func (c *Client) allBlocked(s *session) bool {
	for _, g := range s.Groups {
		if !g.Blocked || g.Grant.Final != nil {
			return false
		}
	}
	return true
}

// Commit binds the credit session to the PDN created with its quotas.
func (c *Client) Commit(cpSEID uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.byCPSEID[cpSEID]
	if s == nil {
		return nil
	}
	s.Committed = true
	return c.writeLocked(s)
}

// Abandon terminates the credit session of a PDN that was not created.
func (c *Client) Abandon(cpSEID uint64) {
	c.terminate(cpSEID, terminationNotProvided)
}

// Released terminates the credit session after the PDN connection ended.
// The final usage reached Usage before, from the Session Deletion Response.
func (c *Client) Released(cpSEID uint64) {
	c.terminate(cpSEID, terminationLogout)
}

func (c *Client) terminate(cpSEID uint64, cause uint32) {
	c.mu.Lock()
	s := c.byCPSEID[cpSEID]
	if s == nil {
		c.mu.Unlock()
		return
	}
	delete(c.byCPSEID, cpSEID)
	if s.Release && cause == terminationLogout {
		cause = terminationAdmin
	}
	s.State, s.Cause, s.NextAttempt = stateTerminating, cause, 0
	_ = c.writeLocked(s)
	c.enqueueLocked(s)
	c.mu.Unlock()
	c.signal()
}

func reportUsage(r usagereport.Report) Usage {
	seconds := r.Duration() / time.Second
	return Usage{Input: r.UplinkBytes, Output: r.DownlinkBytes, Seconds: uint32(max(seconds, 0))}
}

// Usage takes the PGW-U's usage reports for a PDN's quota URRs (TS 29.244
// clause 5.2.2.2) and decides the reporting reason (TS 32.299 clause
// 7.2.175). Reports of other URRs are ignored.
func (c *Client) Usage(cpSEID uint64, reports []usagereport.Report) {
	c.mu.Lock()
	s := c.byCPSEID[cpSEID]
	if s == nil {
		c.mu.Unlock()
		return
	}
	changed := false
	for _, report := range reports {
		var g *group
		for _, candidate := range s.Groups {
			if candidate.URRID == report.URRID {
				g = candidate
			}
		}
		if g == nil {
			continue
		}
		changed = true
		g.Used = g.Used.add(reportUsage(report))
		switch {
		case report.Trigger&(pfcp.UsageReportTriggerVolumeQuota|pfcp.UsageReportTriggerTimeQuota) != 0:
			c.exhausted.Add(1)
			if g.Grant.Final != nil {
				g.FinalReached = true
			} else if !g.Blocked && !g.Free {
				g.Reason, g.Update = ReasonQuotaExhausted, true
			}
		case report.Trigger&(pfcp.UsageReportTriggerVolumeThreshold|pfcp.UsageReportTriggerTimeThreshold) != 0:
			if g.Grant.Final == nil && !g.Blocked && !g.Free && !g.Update {
				c.thresholds.Add(1)
				g.Reason, g.Update = ReasonThreshold, true
			}
		case report.Trigger&pfcp.UsageReportTriggerImmediate != 0:
			if g.QueryUntil != 0 {
				g.QueryUntil, g.Update = 0, true
			}
		}
	}
	if changed {
		_ = c.writeLocked(s)
		c.enqueueLocked(s)
	}
	c.mu.Unlock()
	if changed {
		c.signal()
	}
}

// applyGrants installs an answer's grants (c.mu held). reported is the usage
// the request carried, which the OCS has now accounted.
func (c *Client) applyGrants(s *session, grants []Grant, reported map[uint32]Usage) {
	now := c.cfg.Now()
	byRG := make(map[uint32]Grant, len(grants))
	for _, grant := range grants {
		byRG[grant.RatingGroup] = grant
	}
	for _, g := range s.Groups {
		used, asked := reported[g.RatingGroup]
		if reported != nil && !asked {
			continue // an unsolicited MSCC cannot renew an unrelated URR
		}
		if asked {
			g.Used = Usage{Input: g.Used.Input - min(g.Used.Input, used.Input), Output: g.Used.Output - min(g.Used.Output, used.Output), Seconds: g.Used.Seconds - min(g.Used.Seconds, used.Seconds)}
		}
		grant, answered := byRG[g.RatingGroup]
		if !answered {
			// A requested group omitted from the CCA has no grant (TS 32.299
			// clause 6.3.4). Finish this request before waiting for a new trigger.
			g.Update, g.QueryUntil, g.Reason, g.ValidUntil, g.FinalReached = false, 0, 0, 0, false
			if !g.Free {
				g.Blocked, g.Grant = true, Grant{RatingGroup: g.RatingGroup}
			}
			continue
		}
		g.Update, g.QueryUntil, g.Reason = false, 0, 0
		g.Grant, g.ValidUntil, g.FinalReached = grant, 0, false
		if grant.ValidityTime > 0 {
			g.ValidUntil = now.Add(grant.ValidityTime).UnixNano()
		}
		switch {
		case grant.ResultCode == resultNotApplicable:
			g.Free, g.Blocked = true, false
		case grant.ResultCode == resultCreditLimit || grant.ResultCode >= 4000:
			g.Blocked, g.Free = true, false
			if grant.Final == nil {
				g.Grant.Units = Units{}
			}
		default:
			g.Blocked = grant.Units.Empty() && grant.Final == nil
			g.Free = false
		}
		if grant.Final != nil {
			c.finalUnits.Add(1)
			if grant.Final.Action != FinalTerminate {
				c.restricted.Add(1)
			}
			if grant.Units.Empty() {
				// RFC 4006 section 5.6: final action at once.
				g.FinalReached = true
			}
		}
	}
}

// quotas converts the groups' grants for the PGW-U (c.mu held).
func (c *Client) quotas(s *session, requested map[uint32]Usage) []Quota {
	out := make([]Quota, 0, len(s.Groups))
	for _, g := range s.Groups {
		if _, ok := requested[g.RatingGroup]; requested != nil && !ok {
			continue
		}
		q := Quota{URRID: g.URRID, RatingGroup: g.RatingGroup}
		u := g.Grant.Units
		switch {
		case g.Free || s.State == stateUncontrolled:
			q.Unlimited = true
		case g.Blocked || g.FinalReached:
			// RESTRICT_ACCESS and REDIRECT without filters: hold the PDN,
			// forward nothing, ask again on Validity-Time or RAR.
			q.HasVolume, q.HasTotal = true, true
		default:
			if u.HasTotal {
				q.HasVolume, q.HasTotal, q.VolumeTotal = true, true, u.Total
			}
			if u.HasInput {
				q.HasVolume, q.HasUplink, q.Uplink = true, true, u.Input
			}
			if u.HasOutput {
				q.HasVolume, q.HasDownlink, q.Downlink = true, true, u.Output
			}
			if u.HasTime {
				q.HasTime, q.TimeSeconds = true, u.Time
			}
			if !q.HasVolume && !q.HasTime {
				q.Unlimited = true
			}
			// TS 32.299 clauses 7.2.248 and 7.2.235: report when this much
			// is left, so new units arrive before the old ones run out.
			reference := u.Total
			if !u.HasTotal {
				reference = u.Input + u.Output
				if reference < u.Input {
					reference = ^uint64(0)
				}
			}
			if g.Grant.Final == nil && g.Grant.VolumeThreshold != 0 && reference > g.Grant.VolumeThreshold {
				q.VolumeThreshold = reference - g.Grant.VolumeThreshold
			}
			if g.Grant.Final == nil && u.HasTime && g.Grant.TimeThreshold != 0 && u.Time > g.Grant.TimeThreshold {
				q.TimeThreshold = u.Time - g.Grant.TimeThreshold
			}
		}
		out = append(out, q)
	}
	return out
}

func (c *Client) origin(peer int) origin {
	p := c.cfg.Peers[peer]
	return origin{host: c.cfg.OriginHost, realm: c.cfg.OriginRealm, peerHost: p.PeerHost, peerRealm: p.PeerRealm, context: c.cfg.ServiceContext}
}

// exchange sends a request to the session's OCS within Tx and, when failure
// handling allows (RFC 4006 section 5.5), fails over to the next with the
// T flag. Protocol errors that mean the request was not delivered count as
// failures.
func (c *Client) exchange(ctx context.Context, s *session, kind, number uint32, retransmit bool, build func(peer int) *diam.Message) (Answer, int, error) {
	c.mu.Lock()
	first := s.Peer
	handling := c.cfg.FailureHandling
	if s.Handling != nil {
		handling = *s.Handling
	}
	c.mu.Unlock()
	order := []int{first}
	if kind == requestTermination || handling != FailureTerminate {
		for index := range c.transports {
			if index != first {
				order = append(order, index)
			}
		}
	}
	index := min(int(kind), 3)
	var lastErr error
	for attempt, peer := range order {
		if peer >= len(c.transports) {
			continue
		}
		m := build(peer)
		if attempt > 0 || retransmit {
			m.Header.CommandFlags |= diam.RetransmittedFlag
			if attempt > 0 {
				c.failovers[index].Add(1)
			}
		}
		c.requests[index].Add(1)
		tx, cancel := context.WithTimeout(ctx, c.cfg.Tx)
		var reply *diam.Message
		var err error
		// A journaled CCR can be scheduled before the startup CER/CEA
		// completes. Give the peer the transaction budget to become ready
		// before applying failure handling (RFC 4006 sections 5.5 and 13).
		if retransmit {
			err = c.transports[peer].WaitReady(tx)
		}
		if err == nil {
			reply, err = c.transports[peer].Exchange(tx, m)
		}
		cancel()
		if err == nil {
			var answer Answer
			answer, err = parseAnswer(reply, s.ID, kind, number)
			if err == nil && answer.ResultVendor == 0 && answer.ResultCode >= 3000 && answer.ResultCode < 4000 {
				err = fmt.Errorf("gy: OCS protocol error %d", answer.ResultCode)
			}
			if err == nil {
				c.answers[index].Add(1)
				return answer, peer, nil
			}
		}
		c.failures[index].Add(1)
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return Answer{}, first, lastErr
}

// process does the next piece of work of one session.
func (c *Client) process(ctx context.Context, s *session) {
	c.mu.Lock()
	if s.busy || c.sessions[s.ID] != s {
		c.mu.Unlock()
		return
	}
	now := c.cfg.Now()
	switch {
	case s.State == stateTerminating:
		if s.NextAttempt > now.UnixNano() {
			c.mu.Unlock()
			return
		}
		c.terminateSession(ctx, s)
		return
	case !s.Committed:
		c.mu.Unlock()
		return
	case s.Release:
		if s.NextAttempt > now.UnixNano() {
			c.mu.Unlock()
			return
		}
		s.NextAttempt = now.Add(5 * time.Second).UnixNano()
		c.mu.Unlock()
		c.releasePDN(ctx, s)
		return
	}
	if s.State != stateActive {
		c.mu.Unlock()
		return
	}
	var finalReached bool
	var query []uint32
	var updates []*group
	for _, g := range s.Groups {
		if g.FinalReached && g.Grant.Final != nil && g.Grant.Final.Action == FinalTerminate {
			finalReached = true
		}
		if g.QueryUntil != 0 {
			if g.QueryUntil <= now.UnixNano() {
				// The report did not come; report what is known.
				g.QueryUntil, g.Update = 0, true
			} else {
				continue
			}
		}
		if g.ValidUntil != 0 && g.ValidUntil <= now.UnixNano() && !g.Update {
			// RFC 4006 section 8.33: the grant expired; re-authorise.
			c.validityEnds.Add(1)
			g.ValidUntil, g.Reason = 0, ReasonValidityTime
			g.QueryUntil = now.Add(c.cfg.QueryTimeout).UnixNano()
			query = append(query, g.URRID)
			continue
		}
		if g.Update {
			updates = append(updates, g)
		}
	}
	if finalReached {
		// RFC 4006 section 5.6.1: TERMINATE once the final units are used.
		s.Release = true
		_ = c.writeLocked(s)
		c.mu.Unlock()
		c.releasePDN(ctx, s)
		return
	}
	if len(query) != 0 {
		_ = c.writeLocked(s)
		s.busy = true
		c.mu.Unlock()
		err := c.control.QueryUsage(ctx, s.CPSEID, query)
		c.mu.Lock()
		s.busy = false
		if err != nil {
			for _, g := range s.Groups {
				for _, id := range query {
					if g.URRID == id {
						g.QueryUntil, g.Update = 0, true
					}
				}
			}
		}
		c.enqueueLocked(s)
		c.mu.Unlock()
		c.signal()
		return
	}
	if len(updates) == 0 && s.Pending == nil {
		c.mu.Unlock()
		return
	}
	c.update(ctx, s, updates)
}

// update sends a CCR-U for the groups with a reason to report (c.mu held on
// entry, released on return).
func (c *Client) update(ctx context.Context, s *session, updates []*group) {
	if s.Pending == nil || s.Pending.Kind != requestUpdate {
		s.Number++
		s.Pending = &pendingRequest{Kind: requestUpdate, Number: s.Number, Reported: make(map[uint32]Usage, len(updates))}
		for _, g := range updates {
			s.Pending.Reported[g.RatingGroup] = g.Used
		}
	}
	if len(s.Pending.Reported) == 0 {
		// A recovered pending CCR-U without a group cannot authorize a
		// replacement. Fence the PDN instead of issuing an unscoped request.
		s.Pending, s.Release = nil, true
		c.installUpdate(ctx, s, nil)
		return
	}
	requests := make([]RatingGroupRequest, 0, len(s.Pending.Reported))
	for _, g := range s.Groups {
		used, ok := s.Pending.Reported[g.RatingGroup]
		if !ok {
			continue
		}
		reason := g.Reason
		requests = append(requests, RatingGroupRequest{RatingGroup: g.RatingGroup, ServiceIdentifier: g.Service, Requested: g.requested, Used: &used, Reason: reason})
	}
	retransmit := s.Pending.Sent
	s.Pending.Sent = true
	if err := c.writeLocked(s); err != nil {
		c.mu.Unlock()
		return
	}
	s.busy = true
	number := s.Pending.Number
	c.mu.Unlock()
	answer, peer, err := c.exchange(ctx, s, requestUpdate, number, retransmit, func(index int) *diam.Message {
		return c.origin(index).updateRequest(s.ID, number, requests)
	})
	c.mu.Lock()
	s.busy = false
	if err != nil && ctx.Err() != nil {
		// Shutting down: the journaled request is retransmitted after the
		// restart, with the T flag.
		c.mu.Unlock()
		return
	}
	if err != nil {
		handling := c.cfg.FailureHandling
		if s.Handling != nil {
			handling = *s.Handling
		}
		if handling == FailureContinue {
			// RFC 4006 section 5.7: CONTINUE keeps the service without
			// credit control.
			c.continueFails.Add(1)
			if s.State != stateTerminating {
				s.State = stateUncontrolled
			}
			s.Pending = nil
			c.installUpdate(ctx, s, c.quotas(s, nil))
			return
		}
		s.Release = true
		_ = c.writeLocked(s)
		c.mu.Unlock()
		c.releasePDN(ctx, s)
		return
	}
	s.Peer = peer
	if answer.FailureHandling != nil {
		s.Handling = answer.FailureHandling
	}
	reported := s.Pending.Reported
	s.Pending = nil
	if answer.ResultVendor != 0 || answer.ResultCode != resultSuccess && answer.ResultCode != resultLimitedSuccess && answer.ResultCode != resultCreditLimit {
		// RFC 4006 section 5.6: unknown session, denied service and the
		// like end the PDN connection; CCR-T follows the release.
		s.Release = true
		_ = c.writeLocked(s)
		c.mu.Unlock()
		c.releasePDN(ctx, s)
		return
	}
	c.applyGrants(s, answer.Grants, reported)
	s.Release = s.Release || c.allBlocked(s)
	c.installUpdate(ctx, s, c.quotas(s, reported))
}

// installUpdate serializes grant replacement with subsequent CCRs for the
// same PDN. Each PFCP Update URR starts a new metering period (TS 29.244
// clause 5.2.2.2), even if its numerical values match the previous grant.
func (c *Client) installUpdate(ctx context.Context, s *session, quotas []Quota) {
	s.applying = !s.Release && s.State != stateTerminating
	if err := c.writeLocked(s); err != nil {
		c.applyFailures.Add(1)
		s.applying, s.Release = false, true
	}
	if s.applying {
		s.busy = true
		c.mu.Unlock()
		err := c.control.ApplyQuota(ctx, s.CPSEID, quotas)
		c.mu.Lock()
		s.busy, s.applying = false, false
		if err != nil {
			// The worker may have installed and spent the grant despite a
			// lost answer. Never issue a second installation for this CCA.
			c.applyFailures.Add(1)
			s.Release = true
		}
		if err := c.writeLocked(s); err != nil {
			c.applyFailures.Add(1)
			s.Release = true
		}
	}
	c.enqueueLocked(s)
	c.mu.Unlock()
	c.signal()
}

func (c *Client) releasePDN(ctx context.Context, s *session) {
	if err := c.control.ReleasePDN(ctx, s.CPSEID); err != nil {
		// Retried on the next tick while Release stays set.
		c.applyFailures.Add(1)
	}
}

// terminateSession sends the CCR-T (c.mu held on entry, released on return).
func (c *Client) terminateSession(ctx context.Context, s *session) {
	if !s.Acknowledged && (s.Pending == nil || s.Pending.Kind != requestInitial && s.Pending.Kind != requestTermination) {
		// The OCS never saw the session (CONTINUE after a failed CCR-I).
		_ = c.deleteLocked(s)
		c.mu.Unlock()
		return
	}
	if s.Pending == nil || s.Pending.Kind != requestTermination {
		s.Number++
		s.Pending = &pendingRequest{Kind: requestTermination, Number: s.Number, Reported: make(map[uint32]Usage, len(s.Groups))}
		for _, g := range s.Groups {
			s.Pending.Reported[g.RatingGroup] = g.Used
		}
	}
	requests := make([]RatingGroupRequest, 0, len(s.Groups))
	for _, g := range s.Groups {
		used := s.Pending.Reported[g.RatingGroup]
		requests = append(requests, RatingGroupRequest{RatingGroup: g.RatingGroup, ServiceIdentifier: g.Service, Used: &used, Reason: ReasonFinal})
	}
	retransmit := s.Pending.Sent
	s.Pending.Sent = true
	if err := c.writeLocked(s); err != nil {
		c.mu.Unlock()
		return
	}
	s.busy = true
	number, cause := s.Pending.Number, s.Cause
	c.mu.Unlock()
	_, _, err := c.exchange(ctx, s, requestTermination, number, retransmit, func(index int) *diam.Message {
		return c.origin(index).terminationRequest(s.ID, number, cause, requests)
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	s.busy = false
	if err != nil && ctx.Err() == nil {
		s.Attempts++
		if s.Attempts < c.cfg.TerminationAttempts {
			s.NextAttempt = c.cfg.Now().Add(c.cfg.TerminationRetry).UnixNano()
			_ = c.writeLocked(s)
			return
		}
		c.termDropped.Add(1)
	}
	if err != nil {
		return
	}
	_ = c.deleteLocked(s)
}

// reauth answers an OCS Re-Auth-Request (RFC 4006 section 5.5): RAA with
// DIAMETER_LIMITED_SUCCESS, then a CCR-U with FORCED_REAUTHORISATION for the
// named rating group, or all of them.
func (c *Client) reauth(t *diameter.Transport, conn diam.Conn, m *diam.Message) {
	sid := string(diameter.SingleValue(m.AVP, avp.SessionID, 0))
	result := uint32(diam.UnableToComply)
	if t.Trusted(conn) && t.FromPeer(m) && diameter.Unsigned(m.AVP, avp.AuthApplicationID, 0) == int64(ApplicationID) &&
		diameter.Unsigned(m.AVP, avp.ReAuthRequestType, 0) == 0 {
		rg := diameter.Unsigned(m.AVP, avpRatingGroup, 0)
		now := c.cfg.Now()
		c.mu.Lock()
		s := c.sessions[sid]
		switch {
		case s == nil || s.State == stateTerminating:
			result = resultUnknownSession
		default:
			c.reauths.Add(1)
			result = resultLimitedSuccess
			var query []uint32
			for _, g := range s.Groups {
				if rg >= 0 && g.RatingGroup != uint32(rg) {
					continue
				}
				g.Reason, g.Blocked, g.Free = ReasonForcedReauthorise, false, false
				g.QueryUntil = now.Add(c.cfg.QueryTimeout).UnixNano()
				query = append(query, g.URRID)
			}
			if s.State == stateUncontrolled {
				s.State = stateActive
			}
			_ = c.writeLocked(s)
			if len(query) != 0 {
				go func(cpSEID uint64) {
					ctx, cancel := context.WithTimeout(context.Background(), c.cfg.QueryTimeout)
					defer cancel()
					if err := c.control.QueryUsage(ctx, cpSEID, query); err != nil {
						c.mu.Lock()
						for _, g := range s.Groups {
							if g.QueryUntil != 0 {
								g.QueryUntil, g.Update = 0, true
							}
						}
						c.enqueueLocked(s)
						c.mu.Unlock()
						c.signal()
					}
				}(s.CPSEID)
			}
		}
		c.mu.Unlock()
	}
	answer := m.Answer(result)
	answer.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	t.AddOrigin(answer)
	_, _ = answer.WriteTo(conn)
}

// abort answers an Abort-Session-Request (RFC 6733 section 8.5): the PDN
// connection is released and the credit session ends with CCR-T.
func (c *Client) abort(t *diameter.Transport, conn diam.Conn, m *diam.Message) {
	sid := string(diameter.SingleValue(m.AVP, avp.SessionID, 0))
	result := uint32(diam.UnableToComply)
	var release *session
	if t.Trusted(conn) && t.FromPeer(m) && diameter.Unsigned(m.AVP, avp.AuthApplicationID, 0) == int64(ApplicationID) {
		c.mu.Lock()
		s := c.sessions[sid]
		if s == nil || s.State == stateTerminating {
			result = resultUnknownSession
		} else {
			c.aborts.Add(1)
			result = resultSuccess
			s.Release = true
			_ = c.writeLocked(s)
			release = s
		}
		c.mu.Unlock()
	}
	answer := m.Answer(result)
	answer.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	t.AddOrigin(answer)
	_, _ = answer.WriteTo(conn)
	if release != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			c.releasePDN(ctx, release)
		}()
	}
}

// Stats snapshots the counters.
func (c *Client) Stats() Stats {
	var out Stats
	c.mu.Lock()
	for _, s := range c.sessions {
		out.Sessions++
		switch s.State {
		case stateUncontrolled:
			out.Uncontrolled++
		case stateTerminating:
			out.Terminating++
		}
	}
	c.mu.Unlock()
	for index := range out.Requests {
		out.Requests[index], out.Answers[index] = c.requests[index].Load(), c.answers[index].Load()
		out.Failures[index], out.Failovers[index] = c.failures[index].Load(), c.failovers[index].Load()
	}
	out.Denied, out.NotApplicable, out.ContinueFailures = c.denied.Load(), c.notApplicable.Load(), c.continueFails.Load()
	out.QuotaExhausted, out.Thresholds, out.ValidityEnds = c.exhausted.Load(), c.thresholds.Load(), c.validityEnds.Load()
	out.FinalUnits, out.Restricted, out.ReAuths, out.Aborts = c.finalUnits.Load(), c.restricted.Load(), c.reauths.Load(), c.aborts.Load()
	out.TerminationsDropped, out.ApplyFailures = c.termDropped.Load(), c.applyFailures.Load()
	for _, t := range c.transports {
		if t.Ready() {
			out.PeersReady++
		}
	}
	return out
}

// Close stops journaling. Run must have returned.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.journal.Close()
}

// BearerURR returns the URR a PDN's bearers are charged to: its first rating
// group's. Zero means the PDN is not online charged.
func (c *Client) BearerURR(cpSEID uint64) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.byCPSEID[cpSEID]
	if s == nil || s.State == stateTerminating || s.State == stateUncontrolled || len(s.Groups) == 0 {
		return 0
	}
	return s.Groups[0].URRID
}

// Rebuild returns the quotas for re-creating a charged PDN's PGW-U session,
// all closed: the lost session's unreported usage is unknown, so units come
// only from the re-authorisation that follows (Reauthorise).
func (c *Client) Rebuild(cpSEID uint64) ([]Quota, uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.byCPSEID[cpSEID]
	if s == nil || s.State == stateTerminating || s.State == stateUncontrolled || len(s.Groups) == 0 {
		return nil, 0, false
	}
	out := make([]Quota, 0, len(s.Groups))
	for _, g := range s.Groups {
		out = append(out, Quota{URRID: g.URRID, RatingGroup: g.RatingGroup, HasVolume: true, HasTotal: true})
	}
	return out, s.Groups[0].URRID, true
}

// Reauthorise reports the known usage and asks for new units for every
// rating group (TS 32.299 clause 7.2.175, FORCED_REAUTHORISATION) after the
// PGW-U session was rebuilt with closed quotas.
func (c *Client) Reauthorise(cpSEID uint64) {
	c.mu.Lock()
	s := c.byCPSEID[cpSEID]
	if s == nil || s.State != stateActive {
		c.mu.Unlock()
		return
	}
	for _, g := range s.Groups {
		g.Reason, g.Update, g.QueryUntil = ReasonForcedReauthorise, true, 0
	}
	c.reauths.Add(1)
	_ = c.writeLocked(s)
	c.enqueueLocked(s)
	c.mu.Unlock()
	c.signal()
}
