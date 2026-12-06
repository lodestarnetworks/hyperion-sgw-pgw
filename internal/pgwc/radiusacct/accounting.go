// Package radiusacct sends RADIUS accounting for PDN connections on SGi (TS
// 29.061 clause 16.3, RFC 2866): Start when a PDN is created, Interim-Update
// periodically and Stop when it ends, with the volumes the PGW-U reports.
//
// Records survive a restart in their own journal, which holds no subscriber
// identity. Identities enabled by the operator are read from the sealed
// identity vault when a record is built.
package radiusacct

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/radius"
)

// UserName selects what goes into User-Name (RFC 2865 section 5.1).
type UserName string

const (
	UserNameSubscriberKey UserName = "subscriber_key"
	UserNameIMSI          UserName = "imsi"
	UserNameMSISDN        UserName = "msisdn"
	UserNameAPN           UserName = "apn"
)

// Config configures accounting.
type Config struct {
	Client        *radius.Client
	NASIPAddress  netip.Addr
	NASIdentifier string
	// SessionOnly sends Start and Stop with Acct-Status-Type,
	// Acct-Session-Id, NAS-Identifier and Event-Timestamp only, and no
	// Interim-Update: the contract of the earlier Start/Stop-only client
	// (radius_accounting collector). Without Acct-Delay-Time a
	// retransmission is the same datagram.
	SessionOnly bool
	// SessionKey keys Acct-Session-Id (see SessionID); the subscriber salt.
	// Without it, sessions get random identifiers.
	SessionKey []byte
	// APNs limits accounting to these APNs; empty accounts every APN.
	APNs map[string]bool
	// InterimInterval spaces Interim-Updates; zero sends none.
	InterimInterval time.Duration
	UserName        UserName
	// Identity-bearing attributes; each needs Lodestar's privacy sign-off.
	SendIMSI, SendMSISDN, SendIMEISV, SendUserLocation bool
	// SendUEAddress adds Framed-IP-Address and Framed-IPv6-Prefix. The
	// address then waits in the vault, never in the journal.
	SendUEAddress bool
	// Vault keeps the enabled identities between Start and Stop. Required
	// when any identity is enabled.
	Vault           *identity.Vault
	JournalPath     string
	JournalIdentity []byte
	JournalMaxBytes int64
	Workers         int
	// RetryMax caps the back-off after every server failed.
	RetryMax time.Duration
	Now      func() time.Time
}

func (c Config) identities() bool {
	return c.SendIMSI || c.SendMSISDN || c.SendIMEISV || c.SendUEAddress || c.UserName == UserNameIMSI || c.UserName == UserNameMSISDN
}

// Control lets accounting ask the PGW-U for current usage before an
// Interim-Update; the reports arrive through Usage before it returns.
type Control interface {
	QueryUsage(ctx context.Context, cpSEID uint64) error
}

// PDN describes a new PDN connection; it holds no subscriber identity.
type PDN struct {
	// ID is the PGW-C's PDN generation, which with Started names the
	// accounting session.
	ID               uint64
	CPSEID           uint64
	ChargingID       uint32
	APN              string
	EBI, PDNType     uint8
	SubscriberKey    string
	IPv4             netip.Addr
	IPv6             netip.Prefix
	SGW, PGW         netip.Addr
	RAT              uint8
	ServingPLMN      string
	TimeZone         []byte
	UserLocationInfo []byte
	Started          time.Time
}

// LivePDN identifies a PDN that survived a restart.
type LivePDN struct {
	CPSEID     uint64
	ChargingID uint32
}

// Stats are counters and gauges for /metrics.
type Stats struct {
	Sessions, Pending                uint64
	Starts, Interims, Stops          uint64
	Failed, IdentityMissing, Queries uint64
	// Unconfirmed counts delivery rounds that ended without an
	// authenticated answer after every attempt (the record is kept and
	// sent again); Drops counts records the journal could not take.
	Unconfirmed, Drops uint64
	Client             radius.Stats
}

// Acknowledged counts the records a server confirmed.
func (s Stats) Acknowledged() uint64 { return s.Starts + s.Interims + s.Stops }

type record struct {
	Status uint32    `json:"status"`
	Event  time.Time `json:"event"`
	In     uint64    `json:"in,omitempty"`
	Out    uint64    `json:"out,omitempty"`
	InPkt  uint64    `json:"in_pkt,omitempty"`
	OutPkt uint64    `json:"out_pkt,omitempty"`
	Cause  uint32    `json:"cause,omitempty"`
}

type account struct {
	SessionID     string `json:"session_id"`
	CPSEID        uint64 `json:"cp_seid"`
	ChargingID    uint32 `json:"charging_id"`
	APN           string `json:"apn"`
	EBI           uint8  `json:"ebi,omitempty"`
	PDNType       uint8  `json:"pdn_type,omitempty"`
	SubscriberKey string `json:"subscriber_key"`
	// IPv4 and IPv6 are the UE address, kept in memory only and only with
	// SendUEAddress; after a restart the vault provides it.
	IPv4        netip.Addr   `json:"-"`
	IPv6        netip.Prefix `json:"-"`
	SGW         netip.Addr   `json:"sgw,omitzero"`
	PGW         netip.Addr   `json:"pgw,omitzero"`
	RAT         uint8        `json:"rat,omitempty"`
	ServingPLMN string       `json:"plmn,omitempty"`
	TimeZone    []byte       `json:"tz,omitempty"`
	Started     time.Time    `json:"started"`
	In          uint64       `json:"in_octets,omitempty"`
	Out         uint64       `json:"out_octets,omitempty"`
	InPackets   uint64       `json:"in_packets,omitempty"`
	OutPackets  uint64       `json:"out_packets,omitempty"`
	LastInterim time.Time    `json:"last_interim"`
	Pending     []record     `json:"pending,omitempty"`
	Ended       bool         `json:"ended,omitempty"`
	Vaulted     bool         `json:"vaulted,omitempty"`
	Attempts    int          `json:"attempts,omitempty"`
	NextAttempt time.Time    `json:"next_attempt,omitzero"`
	// Location is the user location for 3GPP-User-Location-Info; personal
	// data, so it is kept in memory only and lost at a restart.
	Location []byte `json:"-"`
	busy     bool
}

type journalRecord struct {
	Version uint8    `json:"v"`
	Op      string   `json:"op"`
	ID      string   `json:"id,omitempty"`
	Account *account `json:"a,omitempty"`
}

// Manager sends the accounting of one PGW-C.
type Manager struct {
	cfg     Config
	control Control

	mu            sync.Mutex
	journal       *controlstate.Journal
	snapshotBytes int64
	accounts      map[string]*account
	byCPSEID      map[uint64]*account
	ready         map[string]struct{}
	wake          chan struct{}

	starts, interims, stops, failed, missing, queries atomic.Uint64
	unconfirmed, drops                                atomic.Uint64
}

// SessionID is a PDN connection's Acct-Session-Id: HMAC-SHA256, keyed by the
// subscriber salt, over the NAS-Identifier, the PDN generation and its
// creation time, as the earlier Start/Stop-only client derived it. It stays
// the same across restarts and shared-secret changes and reveals neither
// the PDN nor the subscriber.
func SessionID(key []byte, nasIdentifier string, id uint64, created time.Time) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("pgwc/radius/accounting/v1\x00"))
	h.Write([]byte(nasIdentifier))
	var generation [16]byte
	binary.BigEndian.PutUint64(generation[:8], id)
	binary.BigEndian.PutUint64(generation[8:], uint64(created.UnixNano()))
	h.Write(generation[:])
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// Open replays the journal; accounts without a surviving PDN get a Stop.
func Open(cfg Config, control Control, live []LivePDN) (*Manager, error) {
	if cfg.Client == nil || control == nil {
		return nil, errors.New("radiusacct: a RADIUS client and a usage control are required")
	}
	if cfg.identities() && cfg.Vault == nil {
		return nil, errors.New("radiusacct: identity attributes need the identity vault")
	}
	if cfg.UserName == "" {
		cfg.UserName = UserNameSubscriberKey
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 8
	}
	if cfg.RetryMax <= 0 {
		cfg.RetryMax = 5 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SessionOnly {
		cfg.InterimInterval = 0
	}
	m := &Manager{cfg: cfg, control: control, accounts: make(map[string]*account), byCPSEID: make(map[uint64]*account),
		ready: make(map[string]struct{}), wake: make(chan struct{}, 1)}
	if cfg.JournalPath == "" {
		// A PGW-C without durable session state keeps records in memory, as
		// the earlier Start/Stop-only client did: they do not survive a
		// restart, and neither do the PDNs.
		return m, nil
	}
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: cfg.JournalPath, Magic: "LSNRACC1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes, MaxRecordBytes: 64 << 10,
	}, func(_ uint64, raw []byte) error {
		r, err := decodeRecord(raw)
		if err != nil {
			return err
		}
		switch r.Op {
		case "put":
			if r.Account == nil || r.Account.SessionID == "" {
				return errors.New("radiusacct: invalid journal account")
			}
			m.accounts[r.Account.SessionID] = r.Account
		case "del":
			delete(m.accounts, r.ID)
		default:
			return fmt.Errorf("radiusacct: unknown journal record %q", r.Op)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.journal = journal
	alive := make(map[uint64]uint32, len(live))
	for _, pdn := range live {
		alive[pdn.CPSEID] = pdn.ChargingID
	}
	now := cfg.Now()
	for id, a := range m.accounts {
		raw, _ := json.Marshal(journalRecord{Version: 1, Op: "put", Account: a})
		m.snapshotBytes += controlstate.DataFrameBytes(len(raw))
		if charging, ok := alive[a.CPSEID]; !a.Ended && (!ok || charging != a.ChargingID) {
			// The PDN ended while the PGW-C was down (TS 29.061 16.3.3).
			a.Ended = true
			a.Pending = append(a.Pending, m.stopRecord(a, radius.TerminateLostService, now))
		}
		if !a.Ended {
			m.byCPSEID[a.CPSEID] = a
		}
		if len(a.Pending) != 0 {
			m.ready[id] = struct{}{}
		}
	}
	if err := journal.Start(); err != nil {
		_ = journal.Close()
		return nil, err
	}
	return m, nil
}

func decodeRecord(raw []byte) (journalRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var r journalRecord
	if err := decoder.Decode(&r); err != nil {
		return journalRecord{}, err
	}
	if r.Version != 1 {
		return journalRecord{}, fmt.Errorf("radiusacct: unsupported journal version %d", r.Version)
	}
	return r, nil
}

func (m *Manager) writeLocked(a *account) error {
	if m.journal == nil {
		return nil
	}
	raw, err := json.Marshal(journalRecord{Version: 1, Op: "put", Account: a})
	if err != nil {
		return err
	}
	if m.journal.NeedsCompaction(m.snapshotBytes, len(raw)) {
		records := make([][]byte, 0, len(m.accounts))
		var total int64
		for _, live := range m.accounts {
			encoded, _ := json.Marshal(journalRecord{Version: 1, Op: "put", Account: live})
			records = append(records, encoded)
			total += controlstate.DataFrameBytes(len(encoded))
		}
		if err := m.journal.Compact(records); err != nil {
			return err
		}
		m.snapshotBytes = total
	}
	if err := m.journal.Append(raw); err != nil {
		return err
	}
	m.snapshotBytes += controlstate.DataFrameBytes(len(raw))
	return nil
}

func (m *Manager) deleteLocked(a *account) {
	if m.journal != nil {
		raw, _ := json.Marshal(journalRecord{Version: 1, Op: "del", ID: a.SessionID})
		_ = m.journal.Append(raw)
		encoded, _ := json.Marshal(journalRecord{Version: 1, Op: "put", Account: a})
		m.snapshotBytes -= controlstate.DataFrameBytes(len(encoded))
	}
	delete(m.accounts, a.SessionID)
	if m.byCPSEID[a.CPSEID] == a {
		delete(m.byCPSEID, a.CPSEID)
	}
}

func (m *Manager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Accounted reports whether an APN is accounted.
func (m *Manager) Accounted(apn string) bool { return len(m.cfg.APNs) == 0 || m.cfg.APNs[apn] }

// Started opens accounting for a created PDN and queues its Start. The
// identities go to the vault only when the operator enabled them.
func (m *Manager) Started(pdn PDN, ids identity.Identities) {
	if !m.Accounted(pdn.APN) {
		return
	}
	started := pdn.Started
	if started.IsZero() {
		started = m.cfg.Now()
	}
	// Acct-Session-Id: unique per PGW (TS 29.061 table 16.4.7.1-1).
	sessionID := SessionID(m.cfg.SessionKey, m.cfg.NASIdentifier, pdn.ID, started)
	if len(m.cfg.SessionKey) == 0 {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			m.drops.Add(1)
			return
		}
		sessionID = hex.EncodeToString(random[:])
	}
	a := &account{SessionID: sessionID, CPSEID: pdn.CPSEID, ChargingID: pdn.ChargingID, APN: pdn.APN, EBI: pdn.EBI,
		PDNType: pdn.PDNType, SubscriberKey: pdn.SubscriberKey, SGW: pdn.SGW, PGW: pdn.PGW, RAT: pdn.RAT,
		ServingPLMN: pdn.ServingPLMN, TimeZone: pdn.TimeZone, Started: started, LastInterim: started}
	stored := identity.Identities{}
	if m.cfg.SendIMSI || m.cfg.UserName == UserNameIMSI {
		stored.IMSI = ids.IMSI
	}
	if m.cfg.SendMSISDN || m.cfg.UserName == UserNameMSISDN {
		stored.MSISDN = ids.MSISDN
	}
	if m.cfg.SendIMEISV {
		stored.IMEISV = ids.IMEISV
	}
	if m.cfg.SendUEAddress {
		a.IPv4, a.IPv6 = pdn.IPv4, pdn.IPv6
		stored.IPv4, stored.IPv6 = pdn.IPv4, pdn.IPv6
	}
	if !stored.Empty() {
		if err := m.cfg.Vault.Put("acct:"+a.SessionID, stored); err != nil {
			m.missing.Add(1)
		} else {
			a.Vaulted = true
		}
	}
	if m.cfg.SendUserLocation {
		a.Location = append([]byte(nil), pdn.UserLocationInfo...)
	}
	a.Pending = []record{{Status: radius.StatusStart, Event: a.Started}}
	m.mu.Lock()
	if old := m.byCPSEID[pdn.CPSEID]; old != nil && !old.Ended {
		old.Ended = true
		old.Pending = append(old.Pending, m.stopRecord(old, radius.TerminateNASRequest, a.Started))
		_ = m.writeLocked(old)
		m.ready[old.SessionID] = struct{}{}
	}
	if err := m.writeLocked(a); err != nil {
		m.mu.Unlock()
		m.drops.Add(1)
		return
	}
	m.accounts[a.SessionID] = a
	m.byCPSEID[a.CPSEID] = a
	m.ready[a.SessionID] = struct{}{}
	m.mu.Unlock()
	m.signal()
}

// Usage adds a PDN's usage reports to its counters. Online-charging URRs
// count the same packets as the bearers' URRs and are skipped.
func (m *Manager) Usage(cpSEID uint64, reports []usagereport.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.byCPSEID[cpSEID]
	if a == nil {
		return
	}
	changed := false
	for _, report := range reports {
		if charging.IsQuotaURR(report.URRID) {
			continue
		}
		// RFC 2866 5.3/5.4: input is from the user (uplink).
		a.In += report.UplinkBytes
		a.Out += report.DownlinkBytes
		a.InPackets += report.UplinkPackets
		a.OutPackets += report.DownlinkPackets
		changed = true
	}
	if changed {
		_ = m.writeLocked(a)
	}
}

func (m *Manager) stopRecord(a *account, cause uint32, at time.Time) record {
	return record{Status: radius.StatusStop, Event: at, In: a.In, Out: a.Out, InPkt: a.InPackets, OutPkt: a.OutPackets, Cause: cause}
}

// Ended queues the Stop of a released PDN. The PGW-U's final usage reached
// Usage before, from the Session Deletion Response.
func (m *Manager) Ended(cpSEID uint64, cause uint32) {
	m.mu.Lock()
	a := m.byCPSEID[cpSEID]
	if a == nil || a.Ended {
		m.mu.Unlock()
		return
	}
	delete(m.byCPSEID, cpSEID)
	a.Ended = true
	// A queued Interim-Update is superseded by the Stop.
	kept := a.Pending[:0]
	for _, r := range a.Pending {
		if r.Status != radius.StatusInterim {
			kept = append(kept, r)
		}
	}
	a.Pending = append(kept, m.stopRecord(a, cause, m.cfg.Now()))
	a.NextAttempt = time.Time{}
	_ = m.writeLocked(a)
	m.ready[a.SessionID] = struct{}{}
	m.mu.Unlock()
	m.signal()
}

// Run sends queued records and Interim-Updates until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range m.cfg.Workers {
		wg.Add(1)
		go func() { defer wg.Done(); m.worker(ctx) }()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.tick()
		}
	}
}

func (m *Manager) tick() {
	now := m.cfg.Now()
	m.mu.Lock()
	for id, a := range m.accounts {
		if a.busy {
			continue
		}
		due := len(a.Pending) != 0 && !now.Before(a.NextAttempt)
		if m.cfg.InterimInterval > 0 && !a.Ended && now.Sub(a.LastInterim) >= m.cfg.InterimInterval {
			due = true
		}
		if due {
			m.ready[id] = struct{}{}
		}
	}
	m.mu.Unlock()
	m.signal()
}

func (m *Manager) worker(ctx context.Context) {
	for {
		m.mu.Lock()
		var next *account
		for id := range m.ready {
			delete(m.ready, id)
			if a := m.accounts[id]; a != nil && !a.busy {
				next = a
				a.busy = true
				break
			}
		}
		more := len(m.ready) != 0
		m.mu.Unlock()
		if next == nil {
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			}
			continue
		}
		if more {
			m.signal()
		}
		m.process(ctx, next)
		m.mu.Lock()
		next.busy = false
		m.mu.Unlock()
	}
}

// process sends an account's due interim and queued records in order.
func (m *Manager) process(ctx context.Context, a *account) {
	now := m.cfg.Now()
	m.mu.Lock()
	interim := m.cfg.InterimInterval > 0 && !a.Ended && now.Sub(a.LastInterim) >= m.cfg.InterimInterval
	cpSEID := a.CPSEID
	m.mu.Unlock()
	if interim {
		// TS 29.061 16.3.2: the Interim-Update carries the volume so far.
		m.queries.Add(1)
		if err := m.control.QueryUsage(ctx, cpSEID); err != nil && ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		if !a.Ended {
			kept := a.Pending[:0]
			for _, r := range a.Pending {
				if r.Status != radius.StatusInterim {
					kept = append(kept, r)
				}
			}
			a.Pending = append(kept, record{Status: radius.StatusInterim, Event: now, In: a.In, Out: a.Out, InPkt: a.InPackets, OutPkt: a.OutPackets})
			a.LastInterim = now
			_ = m.writeLocked(a)
		}
		m.mu.Unlock()
	}
	for {
		m.mu.Lock()
		if len(a.Pending) == 0 || now.Before(a.NextAttempt) {
			m.mu.Unlock()
			return
		}
		r := a.Pending[0]
		snapshot := *a
		m.mu.Unlock()
		attributes, err := m.attributes(snapshot, r)
		if err != nil {
			m.failed.Add(1)
			return
		}
		_, err = m.cfg.Client.Send(ctx, r.Event, func(delay time.Duration) []radius.Attribute {
			if m.cfg.SessionOnly {
				return attributes
			}
			return append(attributes, radius.Integer(radius.AttrAcctDelayTime, uint32(min(delay/time.Second, math.MaxUint32))))
		})
		m.mu.Lock()
		if err != nil {
			if ctx.Err() == nil {
				m.failed.Add(1)
				if errors.Is(err, radius.ErrNoServer) {
					m.unconfirmed.Add(1)
				}
				a.Attempts++
				backoff := min(time.Duration(1<<min(a.Attempts, 10))*time.Second, m.cfg.RetryMax)
				a.NextAttempt = m.cfg.Now().Add(backoff)
				_ = m.writeLocked(a)
			}
			m.mu.Unlock()
			return
		}
		switch r.Status {
		case radius.StatusStart:
			m.starts.Add(1)
		case radius.StatusInterim:
			m.interims.Add(1)
		case radius.StatusStop:
			m.stops.Add(1)
		}
		a.Pending = a.Pending[1:]
		a.Attempts, a.NextAttempt = 0, time.Time{}
		if r.Status == radius.StatusStop {
			vaulted := a.Vaulted
			m.deleteLocked(a)
			m.mu.Unlock()
			if vaulted {
				_ = m.cfg.Vault.Delete("acct:" + a.SessionID)
			}
			return
		}
		_ = m.writeLocked(a)
		m.mu.Unlock()
	}
}

func octets(value uint64) (low, high uint32) { return uint32(value), uint32(value >> 32) }

// attributes builds an Accounting-Request (TS 29.061 table 16.4.7.1-1).
func (m *Manager) attributes(a account, r record) ([]radius.Attribute, error) {
	if m.cfg.SessionOnly {
		// RFC 2866 sections 5.1 and 5.5, RFC 2865 section 5.32, RFC 2869
		// section 5.3: what the collector form has always sent.
		out := []radius.Attribute{
			radius.String(radius.AttrNASIdentifier, m.cfg.NASIdentifier),
			radius.Integer(radius.AttrAcctStatusType, r.Status),
			radius.String(radius.AttrAcctSessionID, a.SessionID),
			radius.Integer(radius.AttrEventTimestamp, uint32(r.Event.Unix())),
		}
		return out, nil
	}
	var ids identity.Identities
	if a.Vaulted {
		stored, ok, err := m.cfg.Vault.Get("acct:" + a.SessionID)
		if err != nil || !ok {
			m.missing.Add(1)
		} else {
			ids = stored
		}
	}
	userName := a.SubscriberKey
	switch m.cfg.UserName {
	case UserNameIMSI:
		userName = ids.IMSI
	case UserNameMSISDN:
		userName = ids.MSISDN
	case UserNameAPN:
		userName = a.APN
	}
	out := []radius.Attribute{
		radius.Integer(radius.AttrAcctStatusType, r.Status),
		radius.String(radius.AttrAcctSessionID, a.SessionID),
		radius.Integer(radius.AttrServiceType, 2),    // Framed
		radius.Integer(radius.AttrFramedProtocol, 7), // GPRS-PDP-Context
		radius.Integer(radius.AttrAcctAuthentic, 2),  // Local
		radius.Integer(radius.AttrNASPortType, 5),    // Virtual
		radius.String(radius.AttrCalledStationID, a.APN),
		radius.Integer(radius.AttrEventTimestamp, uint32(r.Event.Unix())),
	}
	if userName != "" {
		out = append(out, radius.String(radius.AttrUserName, userName))
	}
	if m.cfg.NASIPAddress.Is4() {
		out = append(out, radius.Address(radius.AttrNASIPAddress, m.cfg.NASIPAddress))
	}
	if m.cfg.NASIdentifier != "" {
		out = append(out, radius.String(radius.AttrNASIdentifier, m.cfg.NASIdentifier))
	}
	// TS 29.061 table 16.4.7.1-1 lists the UE address; it is sent only
	// with the operator's switch.
	if m.cfg.SendUEAddress {
		ipv4, ipv6 := a.IPv4, a.IPv6
		if !ipv4.IsValid() && !ipv6.IsValid() {
			ipv4, ipv6 = ids.IPv4, ids.IPv6
		}
		if ipv4.Is4() {
			out = append(out, radius.Address(radius.AttrFramedIPAddress, ipv4))
		}
		if ipv6.IsValid() {
			out = append(out, radius.IPv6Prefix(ipv6))
		}
	}
	if m.cfg.SendMSISDN && ids.MSISDN != "" {
		out = append(out, radius.String(radius.AttrCallingStationID, ids.MSISDN))
	}
	if m.cfg.SendIMSI && ids.IMSI != "" {
		out = append(out, radius.VSA(radius.VSAIMSI, []byte(ids.IMSI)))
	}
	if m.cfg.SendIMEISV && ids.IMEISV != "" {
		out = append(out, radius.VSA(radius.VSAIMEISV, []byte(ids.IMEISV)))
	}
	out = append(out, radius.VSA(radius.VSAChargingID, binary.BigEndian.AppendUint32(nil, a.ChargingID)))
	// TS 29.061 16.4.7.2: 0 IPv4, 2 IPv6, 3 IPv4v6.
	switch a.PDNType {
	case 1:
		out = append(out, radius.VSA(radius.VSAPDPType, binary.BigEndian.AppendUint32(nil, 0)))
	case 2:
		out = append(out, radius.VSA(radius.VSAPDPType, binary.BigEndian.AppendUint32(nil, 2)))
	case 3:
		out = append(out, radius.VSA(radius.VSAPDPType, binary.BigEndian.AppendUint32(nil, 3)))
	}
	for _, peer := range []struct {
		address netip.Addr
		v4, v6  uint8
	}{{a.SGW, radius.VSASGSNAddress, radius.VSASGSNIPv6Address}, {a.PGW, radius.VSAGGSNAddress, radius.VSAGGSNIPv6Address}} {
		switch {
		case peer.address.Is4():
			raw := peer.address.As4()
			out = append(out, radius.VSA(peer.v4, raw[:]))
		case peer.address.Is6():
			raw := peer.address.As16()
			out = append(out, radius.VSA(peer.v6, raw[:]))
		}
	}
	if a.ServingPLMN != "" {
		out = append(out, radius.VSA(radius.VSASGSNMCCMNC, []byte(a.ServingPLMN)))
	}
	if a.RAT != 0 {
		out = append(out, radius.VSA(radius.VSARATType, []byte{a.RAT}))
	}
	if len(a.TimeZone) == 2 {
		out = append(out, radius.VSA(radius.VSAMSTimeZone, a.TimeZone))
	}
	if m.cfg.SendUserLocation && len(a.Location) != 0 {
		out = append(out, radius.VSA(radius.VSAUserLocationInfo, a.Location))
	}
	if r.Status != radius.StatusStart {
		inLow, inHigh := octets(r.In)
		outLow, outHigh := octets(r.Out)
		out = append(out,
			radius.Integer(radius.AttrAcctInputOctets, inLow), radius.Integer(radius.AttrAcctOutputOctets, outLow),
			radius.Integer(radius.AttrAcctInputPackets, uint32(min(r.InPkt, math.MaxUint32))),
			radius.Integer(radius.AttrAcctOutputPackets, uint32(min(r.OutPkt, math.MaxUint32))),
			radius.Integer(radius.AttrAcctSessionTime, uint32(max(r.Event.Sub(a.Started)/time.Second, 0))),
		)
		// RFC 2869 sections 5.1 and 5.2: the 2^32 overflow counts.
		if inHigh != 0 {
			out = append(out, radius.Integer(radius.AttrAcctInputGigawords, inHigh))
		}
		if outHigh != 0 {
			out = append(out, radius.Integer(radius.AttrAcctOutputGiga, outHigh))
		}
	}
	if r.Status == radius.StatusStop {
		out = append(out, radius.Integer(radius.AttrAcctTerminateCause, r.Cause))
	}
	return out, nil
}

// Stats snapshots the counters.
func (m *Manager) Stats() Stats {
	out := Stats{Starts: m.starts.Load(), Interims: m.interims.Load(), Stops: m.stops.Load(), Failed: m.failed.Load(),
		IdentityMissing: m.missing.Load(), Queries: m.queries.Load(), Unconfirmed: m.unconfirmed.Load(), Drops: m.drops.Load(),
		Client: m.cfg.Client.Stats()}
	m.mu.Lock()
	for _, a := range m.accounts {
		if !a.Ended {
			out.Sessions++
		}
		out.Pending += uint64(len(a.Pending))
	}
	m.mu.Unlock()
	return out
}

// Close stops journaling; Run must have returned.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.journal == nil {
		return nil
	}
	return m.journal.Close()
}
