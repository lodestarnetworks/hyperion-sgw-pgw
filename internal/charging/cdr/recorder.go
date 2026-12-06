package cdr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
)

// RecorderConfig configures the records of one gateway node.
type RecorderConfig struct {
	Kind Kind
	File FileConfig
	// Partial records (TS 32.251 clause 5.1.2.2.4): close the record and
	// open the next when its volume or duration reaches a limit or it
	// holds MaxContainers containers. Zero disables a limit.
	VolumeLimit   uint64
	TimeLimit     time.Duration
	MaxContainers int
	// TariffTimes are UTC times of day (minutes after midnight) that close
	// a container with condition tariffTime.
	TariffTimes []int
	// LocationChanges closes a container on every user location change;
	// off, only QoS changes, tariff times and limits do.
	LocationChanges bool
	// Identity-bearing fields; each needs Lodestar's privacy sign-off and
	// the vault.
	IncludeIMSI, IncludeMSISDN, IncludeIMEISV, IncludeUserLocation bool
	Vault                                                          *identity.Vault
	JournalPath                                                    string
	JournalIdentity                                                []byte
	JournalMaxBytes                                                int64
	Now                                                            func() time.Time
}

func (c RecorderConfig) privateFields() bool {
	return c.IncludeIMSI || c.IncludeMSISDN || c.IncludeIMEISV || c.IncludeUserLocation
}

// Control lets the recorder take the current usage before closing a
// container; the reports arrive through Usage before QueryUsage returns.
type Control interface {
	QueryUsage(ctx context.Context, key uint64) error
}

// Opening describes a new PDN connection's record; no identities.
type Opening struct {
	Key                     uint64 // the node's CP-SEID for the PDN
	Gateway                 netip.Addr
	ChargingID              uint32
	ServingNodes            []netip.Addr
	APN                     string
	PDNType                 uint8
	IPv4                    netip.Addr
	IPv6                    netip.Prefix
	ChargingCharacteristics [2]byte
	SelectionMode           uint8
	RAT                     uint8
	TimeZone                []byte
	UserLocation            []byte
	PGWAddressUsed          netip.Addr
	SubscriberKey           string
	QoS                     QoS
	Started                 time.Time
}

// LiveKey identifies a PDN that survived a restart. A node that does not
// keep the PDN's charging ID (the SGW-C) leaves it zero: the key alone then
// matches, which is safe because a key names one live PDN at a time.
type LiveKey struct {
	Key        uint64
	ChargingID uint32
}

// Stats are counters and gauges for /metrics.
type Stats struct {
	Open                                      uint64
	Records, Partials, Files, Containers      uint64
	WriteFailures, QueryFailures, IdentityGap uint64
}

type openRecord struct {
	ID             string      `json:"id"`
	Base           Record      `json:"base"`
	Key            uint64      `json:"key"`
	Containers     []Container `json:"containers,omitempty"`
	Up             uint64      `json:"up,omitempty"`
	Down           uint64      `json:"down,omitempty"`
	RecordVolume   uint64      `json:"record_volume,omitempty"`
	QoS            QoS         `json:"qos"`
	Opening        time.Time   `json:"opening"`
	Sequence       uint32      `json:"sequence,omitempty"`
	Vaulted        bool        `json:"vaulted,omitempty"`
	Closing        *closing    `json:"closing,omitempty"`
	Emitting       *emission   `json:"emitting,omitempty"`
	LastTariff     time.Time   `json:"last_tariff"`
	locationDigest [32]byte
	location       []byte
	busy           bool
	private        bool
	frameBytes     int64
	preparing      bool
}

type closing struct {
	Cause int       `json:"cause"`
	At    time.Time `json:"at"`
}

// emission is a record being written, journaled first with its local
// sequence number so that a crash repeats it with the same number.
type emission struct {
	Record []byte `json:"record"`
	Final  bool   `json:"final"`
}

type meta struct {
	LocalSequence uint32 `json:"local_sequence"`
	FileSequence  uint32 `json:"file_sequence"`
}

type journalRecord struct {
	Version uint8       `json:"v"`
	Op      string      `json:"op"`
	ID      string      `json:"id,omitempty"`
	Record  *openRecord `json:"r,omitempty"`
	Meta    *meta       `json:"m,omitempty"`
}

// Recorder keeps the open records of one node and writes the closed ones.
type Recorder struct {
	cfg     RecorderConfig
	control Control
	writer  *Writer

	mu            sync.Mutex
	journal       *controlstate.Journal
	snapshotBytes int64
	privateFrames bool
	records       map[string]*openRecord
	byKey         map[uint64]*openRecord
	meta          meta
	ready         map[string]struct{}
	wake          chan struct{}
	changes       chan changeRequest

	written, partials, containers, writeFailures, queryFailures, identityGap, changeOverflows atomic.Uint64
}

// changeRequest closes a container after taking the usage up to the change.
type changeRequest struct {
	key       uint64
	decide    func(*openRecord) (ChangeCondition, bool)
	apply     func(*openRecord)
	condition ChangeCondition
}

// OpenRecorder replays the journal: records whose PDN did not survive are
// closed abnormally, and a record caught mid-write is written again.
func OpenRecorder(cfg RecorderConfig, control Control, live []LiveKey) (*Recorder, error) {
	if cfg.Kind != PGWRecord && cfg.Kind != SGWRecord {
		return nil, errors.New("cdr: unknown record kind")
	}
	if cfg.privateFields() && cfg.Vault == nil {
		return nil, errPrivateKey
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.File.Now == nil {
		cfg.File.Now = cfg.Now
	}
	r := &Recorder{cfg: cfg, control: control, records: make(map[string]*openRecord), byKey: make(map[uint64]*openRecord),
		ready: make(map[string]struct{}), wake: make(chan struct{}, 1), changes: make(chan changeRequest, 4096), meta: meta{FileSequence: 1}}
	var migrate bool
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: cfg.JournalPath, Magic: "LSNCDRS1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes, MaxRecordBytes: (256 << 10) + 29,
	}, func(_ uint64, raw []byte) error {
		entry, encrypted, err := r.decodeFrame(raw)
		if err != nil {
			return err
		}
		switch entry.Op {
		case "put":
			if entry.Record == nil || entry.Record.ID == "" {
				return errors.New("cdr: invalid journal record")
			}
			var legacyPrivate bool
			if !encrypted {
				legacyPrivate, err = entry.Record.hasLegacyPrivateData()
				if err != nil {
					return err
				}
				if legacyPrivate && cfg.Vault == nil {
					return errPrivateKey
				}
			}
			migrate = migrate || legacyPrivate
			r.privateFrames = r.privateFrames || encrypted
			entry.Record.private = encrypted || legacyPrivate || cfg.privateFields()
			entry.Record.frameBytes = controlstate.DataFrameBytes(len(raw))
			r.records[entry.Record.ID] = entry.Record
		case "del":
			delete(r.records, entry.ID)
		case "meta":
			if entry.Meta == nil {
				return errors.New("cdr: invalid journal metadata")
			}
			r.meta = *entry.Meta
		default:
			return fmt.Errorf("cdr: unknown journal record %q", entry.Op)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.journal = journal
	if migrate {
		if err := r.compactLocked(true); err != nil {
			_ = journal.Close()
			return nil, fmt.Errorf("cdr: migrate private state: %w", err)
		}
	} else {
		for _, record := range r.records {
			r.snapshotBytes += record.frameBytes
		}
	}
	writer, err := OpenWriter(cfg.File, r.meta.FileSequence)
	if err != nil {
		_ = journal.Close()
		return nil, err
	}
	r.writer = writer
	alive := make(map[uint64]uint32, len(live))
	for _, pdn := range live {
		alive[pdn.Key] = pdn.ChargingID
	}
	now := cfg.Now()
	for id, record := range r.records {
		charging, ok := alive[record.Key]
		if record.Closing == nil && (!ok || charging != 0 && charging != record.Base.ChargingID) {
			// The PDN ended while the node was down.
			record.Closing = &closing{Cause: CauseAbnormalRelease, At: now}
		}
		if record.Closing == nil {
			r.byKey[record.Key] = record
		}
		if record.Closing != nil || record.Emitting != nil {
			r.ready[id] = struct{}{}
		}
	}
	if err := journal.Start(); err != nil {
		_ = writer.Close()
		_ = journal.Close()
		return nil, err
	}
	return r, nil
}

func decodeJournal(raw []byte) (journalRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var entry journalRecord
	if err := decoder.Decode(&entry); err != nil {
		return journalRecord{}, err
	}
	if entry.Version != 1 {
		return journalRecord{}, fmt.Errorf("cdr: unsupported journal version %d", entry.Version)
	}
	return entry, nil
}

// Private PUT frames start with a binary version byte, which cannot start a
// legacy JSON record. The encrypted snapshot contains the opaque record ID
// and the original BER outbox, including its local sequence number.
const sealedPutVersion byte = 2

var errPrivateKey = errors.New("cdr: private charging state requires charging_identity_key_file and its original key")

func (r *Recorder) decodeFrame(raw []byte) (journalRecord, bool, error) {
	encrypted := len(raw) != 0 && raw[0] == sealedPutVersion
	if encrypted {
		if r.cfg.Vault == nil {
			return journalRecord{}, false, errPrivateKey
		}
		plain, err := r.cfg.Vault.OpenCDRState(r.cfg.JournalIdentity, raw[1:])
		if err != nil {
			return journalRecord{}, false, errors.New("cdr: cannot authenticate private charging state with charging_identity_key_file")
		}
		defer clear(plain)
		raw = plain
	}
	entry, err := decodeJournal(raw)
	if encrypted && err == nil && entry.Op != "put" {
		return journalRecord{}, false, errors.New("cdr: invalid sealed record operation")
	}
	return entry, encrypted, err
}

func (r *Recorder) encodeFrame(entry journalRecord) ([]byte, error) {
	raw, err := json.Marshal(entry)
	if err != nil || entry.Record == nil || !entry.Record.private {
		return raw, err
	}
	defer clear(raw)
	sealed, err := r.cfg.Vault.SealCDRState(r.cfg.JournalIdentity, raw)
	if err != nil {
		return nil, err
	}
	return append([]byte{sealedPutVersion}, sealed...), nil
}

// The previous writer could leave private values in both a closed container
// and the BER outbox. Inspect even obsolete transitions so conversion removes
// the clear copies after a subsequent final record or deletion.
func (o *openRecord) hasLegacyPrivateData() (bool, error) {
	if o.Vaulted || hasPrivateFields(o.Base) {
		return true, nil
	}
	for _, container := range o.Containers {
		if len(container.UserLocation) != 0 {
			return true, nil
		}
	}
	if o.Emitting == nil {
		return false, nil
	}
	out, err := Decode(o.Emitting.Record)
	if err != nil {
		return false, fmt.Errorf("cdr: invalid legacy pending record: %w", err)
	}
	return hasPrivateFields(out), nil
}

func hasPrivateFields(out Record) bool {
	if out.IMSI != "" || out.MSISDN != "" || out.IMEISV != "" || len(out.UserLocation) != 0 {
		return true
	}
	for _, container := range out.Containers {
		if len(container.UserLocation) != 0 {
			return true
		}
	}
	return false
}

func (r *Recorder) compactLocked(recovered bool) error {
	metaRaw, err := r.encodeFrame(journalRecord{Version: 1, Op: "meta", Meta: &r.meta})
	if err != nil {
		return err
	}
	frames := [][]byte{metaRaw}
	var owners []*openRecord
	var total int64
	private := false
	for _, live := range r.records {
		encoded, err := r.encodeFrame(journalRecord{Version: 1, Op: "put", Record: live})
		if err != nil {
			return err
		}
		frames = append(frames, encoded)
		owners = append(owners, live)
		total += controlstate.DataFrameBytes(len(encoded))
		private = private || live.private
	}
	if recovered {
		err = r.journal.CompactRecovered(frames)
	} else {
		err = r.journal.Compact(frames)
	}
	if err == nil {
		for i, owner := range owners {
			owner.frameBytes = controlstate.DataFrameBytes(len(frames[i+1]))
		}
		r.snapshotBytes = total
		r.privateFrames = private
	}
	return err
}

func (r *Recorder) appendLocked(entry journalRecord) error {
	raw, err := r.encodeFrame(entry)
	if err != nil {
		return err
	}
	if r.journal.NeedsCompaction(r.snapshotBytes, len(raw)) {
		if err := r.compactLocked(false); err != nil {
			return err
		}
	}
	if err := r.journal.Append(raw); err != nil {
		return err
	}
	if record := entry.Record; record != nil {
		size := controlstate.DataFrameBytes(len(raw))
		r.snapshotBytes += size - record.frameBytes
		record.frameBytes = size
		r.privateFrames = r.privateFrames || record.private
	}
	return nil
}

func (r *Recorder) writeLocked(record *openRecord) error {
	return r.appendLocked(journalRecord{Version: 1, Op: "put", Record: record})
}

func (r *Recorder) signal() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Open starts the record of a created PDN connection.
func (r *Recorder) Open(o Opening, ids identity.Identities) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		r.writeFailures.Add(1)
		return
	}
	started := o.Started
	if started.IsZero() {
		started = r.cfg.Now()
	}
	record := &openRecord{ID: hex.EncodeToString(random[:]), private: r.cfg.privateFields(), Key: o.Key, QoS: o.QoS, Opening: started, LastTariff: started,
		Base: Record{Kind: r.cfg.Kind, SubscriberKey: o.SubscriberKey, GatewayAddress: o.Gateway, ChargingID: o.ChargingID,
			ServingNodes: o.ServingNodes, APN: o.APN, PDNType: o.PDNType, ServedIPv4: o.IPv4, ServedIPv6: o.IPv6,
			DynamicAddress: r.cfg.Kind == PGWRecord, ChargingCharacteristics: o.ChargingCharacteristics, SelectionMode: o.SelectionMode,
			RAT: o.RAT, TimeZone: o.TimeZone, PGWAddressUsed: o.PGWAddressUsed, PDNChargingID: o.ChargingID, StartTime: started,
			NodeID: r.cfg.File.NodeID, ServingNodeIsMME: r.cfg.Kind == SGWRecord}}
	if r.cfg.Kind == SGWRecord {
		record.Base.SubscriberKey = ""
	}
	if r.cfg.IncludeUserLocation {
		record.location = append([]byte(nil), o.UserLocation...)
	}
	record.locationDigest = sha256.Sum256(o.UserLocation)
	stored := identity.Identities{}
	if r.cfg.IncludeIMSI {
		stored.IMSI = ids.IMSI
	}
	if r.cfg.IncludeMSISDN {
		stored.MSISDN = ids.MSISDN
	}
	if r.cfg.IncludeIMEISV {
		stored.IMEISV = ids.IMEISV
	}
	if !stored.Empty() {
		if err := r.cfg.Vault.Put("cdr:"+record.ID, stored); err != nil {
			r.identityGap.Add(1)
		} else {
			record.Vaulted = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.byKey[o.Key]; old != nil && old.Closing == nil {
		old.Closing = &closing{Cause: CauseAbnormalRelease, At: started}
		_ = r.writeLocked(old)
		r.ready[old.ID] = struct{}{}
	}
	if err := r.writeLocked(record); err != nil {
		r.writeFailures.Add(1)
		return
	}
	r.records[record.ID] = record
	r.byKey[o.Key] = record
}

// Usage adds a PDN's usage reports to its current container. Reports from
// online-charging URRs count the same packets and are skipped.
func (r *Recorder) Usage(key uint64, reports []usagereport.Report) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record := r.byKey[key]
	if record == nil {
		return
	}
	changed := false
	for _, report := range reports {
		if charging.IsQuotaURR(report.URRID) {
			continue
		}
		record.Up += report.UplinkBytes
		record.Down += report.DownlinkBytes
		record.RecordVolume += report.UplinkBytes + report.DownlinkBytes
		changed = true
	}
	if !changed {
		return
	}
	_ = r.writeLocked(record)
	if r.cfg.VolumeLimit != 0 && record.RecordVolume >= r.cfg.VolumeLimit {
		r.ready[record.ID] = struct{}{}
		r.signal()
	}
}

// QoSChanged closes the current container with qoSChange (TS 32.251 clause
// 5.1.2.2.1) when the PDN's QoS changed.
func (r *Recorder) QoSChanged(key uint64, qos QoS) {
	r.change(key, func(record *openRecord) (ChangeCondition, bool) {
		if record.QoS == qos {
			return 0, false
		}
		return ChangeQoS, true
	}, func(record *openRecord) { record.QoS = qos })
}

// BearerQoSChanged closes the current container with qoSChange when the
// default bearer's QCI or ARP changed, keeping the APN-AMBR: a node that sees
// only bearer QoS (the SGW-C) reports it this way.
func (r *Recorder) BearerQoSChanged(key uint64, qci, arp uint8) {
	r.change(key, func(record *openRecord) (ChangeCondition, bool) {
		if record.QoS.QCI == qci && record.QoS.ARP == arp {
			return 0, false
		}
		return ChangeQoS, true
	}, func(record *openRecord) { record.QoS.QCI, record.QoS.ARP = qci, arp })
}

// LocationChanged closes the current container with userLocationChange,
// when location changes are configured to.
func (r *Recorder) LocationChanged(key uint64, location []byte) {
	if !r.cfg.LocationChanges {
		return
	}
	digest := sha256.Sum256(location)
	r.change(key, func(record *openRecord) (ChangeCondition, bool) {
		if record.locationDigest == digest {
			return 0, false
		}
		return ChangeUserLocation, true
	}, func(record *openRecord) {
		record.locationDigest = digest
		if r.cfg.IncludeUserLocation {
			record.location = append([]byte(nil), location...)
		}
	})
}

// change queues a container closure; the caller (a GTP procedure) never
// waits for the usage query. A full queue closes the container at once,
// with the usage reported so far.
func (r *Recorder) change(key uint64, decide func(*openRecord) (ChangeCondition, bool), apply func(*openRecord)) {
	r.mu.Lock()
	record := r.byKey[key]
	if record == nil || record.Closing != nil {
		r.mu.Unlock()
		return
	}
	condition, ok := decide(record)
	r.mu.Unlock()
	if !ok {
		return
	}
	request := changeRequest{key: key, decide: decide, apply: apply, condition: condition}
	select {
	case r.changes <- request:
	default:
		r.changeOverflows.Add(1)
		r.applyChange(request)
	}
}

// processChange takes the usage up to the change, then closes the
// container under the old conditions and switches to the new ones.
func (r *Recorder) processChange(ctx context.Context, request changeRequest) {
	query, cancel := context.WithTimeout(ctx, 5*time.Second)
	if err := r.control.QueryUsage(query, request.key); err != nil {
		r.queryFailures.Add(1)
	}
	cancel()
	r.applyChange(request)
}

func (r *Recorder) applyChange(request changeRequest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record := r.byKey[request.key]
	if record == nil || record.Closing != nil {
		return
	}
	if _, still := request.decide(record); !still {
		return
	}
	r.closeContainerLocked(record, request.condition, r.cfg.Now())
	request.apply(record)
	_ = r.writeLocked(record)
	if r.cfg.MaxContainers > 0 && len(record.Containers) >= r.cfg.MaxContainers {
		r.ready[record.ID] = struct{}{}
		r.signal()
	}
}

func (r *Recorder) closeContainerLocked(record *openRecord, condition ChangeCondition, at time.Time) {
	qos := record.QoS
	c := Container{Uplink: record.Up, Downlink: record.Down, Condition: condition, ChangeTime: at, QoS: &qos, RAT: record.Base.RAT}
	if r.cfg.IncludeUserLocation && len(record.location) != 0 {
		c.UserLocation = append([]byte(nil), record.location...)
	}
	record.Containers = append(record.Containers, c)
	record.Up, record.Down = 0, 0
	r.containers.Add(1)
}

// End closes a PDN's record. The final usage reached Usage before, from the
// PFCP Session Deletion Response.
func (r *Recorder) End(key uint64, cause int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record := r.byKey[key]
	if record == nil || record.Closing != nil {
		return
	}
	delete(r.byKey, key)
	record.Closing = &closing{Cause: cause, At: r.cfg.Now()}
	_ = r.writeLocked(record)
	r.ready[record.ID] = struct{}{}
	r.signal()
}

// Run writes due records, rotates files and applies tariff times and the
// record time limit until ctx ends.
func (r *Recorder) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case request := <-r.changes:
					r.processChange(ctx, request)
				}
			}
		}()
	}
	defer wg.Wait()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		r.flush()
		select {
		case <-ctx.Done():
			r.flush()
			return
		case <-ticker.C:
			r.tick()
		case <-r.wake:
		}
	}
}

// tick applies tariff times and time limits, and rotates an old file.
func (r *Recorder) tick() {
	now := r.cfg.Now()
	r.mu.Lock()
	for id, record := range r.records {
		if record.Closing != nil {
			continue
		}
		if crossedTariff(record.LastTariff, now, r.cfg.TariffTimes) {
			// TS 32.251 clause 5.1.2.2.1: a tariff time change closes the
			// container (the volume at that moment is the latest reported).
			r.closeContainerLocked(record, ChangeTariffTime, now)
			record.LastTariff = now
			_ = r.writeLocked(record)
		}
		record.LastTariff = now
		if r.cfg.TimeLimit > 0 && now.Sub(record.Opening) >= r.cfg.TimeLimit ||
			r.cfg.MaxContainers > 0 && len(record.Containers) >= r.cfg.MaxContainers {
			r.ready[id] = struct{}{}
		}
	}
	r.mu.Unlock()
	if err := r.writer.Rotate(); err != nil {
		r.writeFailures.Add(1)
	}
}

// crossedTariff reports whether a configured UTC time of day lies in
// (from, to].
func crossedTariff(from, to time.Time, tariffs []int) bool {
	if len(tariffs) == 0 || !to.After(from) {
		return false
	}
	for _, minute := range tariffs {
		day := time.Date(from.UTC().Year(), from.UTC().Month(), from.UTC().Day(), 0, 0, 0, 0, time.UTC)
		for candidate := day.Add(time.Duration(minute) * time.Minute); !candidate.After(to); candidate = candidate.Add(24 * time.Hour) {
			if candidate.After(from) {
				return true
			}
		}
	}
	return false
}

// flush writes the due final and partial records in one batch.
func (r *Recorder) flush() {
	now := r.cfg.Now()
	r.mu.Lock()
	var due []*openRecord
	var retry []string
	for id := range r.ready {
		delete(r.ready, id)
		record := r.records[id]
		if record == nil || record.busy {
			continue
		}
		if record.Emitting == nil || record.preparing {
			partial := ""
			switch {
			case record.preparing, record.Closing != nil:
			case r.cfg.VolumeLimit != 0 && record.RecordVolume >= r.cfg.VolumeLimit:
				partial = "volume"
			case r.cfg.TimeLimit > 0 && now.Sub(record.Opening) >= r.cfg.TimeLimit:
				partial = "time"
			case r.cfg.MaxContainers > 0 && len(record.Containers) >= r.cfg.MaxContainers:
				partial = "containers"
			default:
				continue
			}
			if err := r.emissionLocked(record, partial, now); err != nil {
				if record.preparing {
					retry = append(retry, id)
				}
				r.writeFailures.Add(1)
				continue
			}
		}
		record.busy = true
		due = append(due, record)
	}
	for _, id := range retry {
		r.ready[id] = struct{}{}
	}
	r.mu.Unlock()
	if len(due) == 0 {
		return
	}
	batch := make([][]byte, 0, len(due))
	for _, record := range due {
		batch = append(batch, record.Emitting.Record)
	}
	err := r.writer.Append(batch)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, record := range due {
		record.busy = false
	}
	if err != nil {
		r.writeFailures.Add(1)
		for _, record := range due {
			r.ready[record.ID] = struct{}{}
		}
		return
	}
	r.meta.FileSequence = r.writer.NextSequence()
	_ = r.appendLocked(journalRecord{Version: 1, Op: "meta", Meta: &r.meta})
	for _, record := range due {
		r.written.Add(1)
		final := record.Emitting.Final
		record.Emitting = nil
		if final {
			_ = r.appendLocked(journalRecord{Version: 1, Op: "del", ID: record.ID})
			r.snapshotBytes -= record.frameBytes
			delete(r.records, record.ID)
			if r.byKey[record.Key] == record {
				delete(r.byKey, record.Key)
			}
			if record.Vaulted {
				_ = r.cfg.Vault.Delete("cdr:" + record.ID)
			}
			continue
		}
		r.partials.Add(1)
		_ = r.writeLocked(record)
	}
}

// emissionLocked closes the last container, encodes the record with the next
// local sequence number and journals it before it is written.
func (r *Recorder) emissionLocked(record *openRecord, partial string, now time.Time) error {
	if record.preparing {
		return r.persistEmissionLocked(record)
	}
	at, cause, final := now, CauseNormalRelease, record.Closing != nil
	if final {
		at, cause = record.Closing.At, record.Closing.Cause
	} else {
		cause = map[string]int{"volume": CauseVolumeLimit, "time": CauseTimeLimit, "containers": CauseMaxChangeCond}[partial]
	}
	r.closeContainerLocked(record, ChangeRecordClosure, at)
	out := record.Base
	out.Containers = record.Containers
	out.OpeningTime = record.Opening
	out.Duration = at.Sub(record.Opening)
	out.CauseForClosing = cause
	r.meta.LocalSequence++
	out.LocalSequence = r.meta.LocalSequence
	if !final || record.Sequence != 0 {
		record.Sequence++
		out.RecordSequence = record.Sequence
	}
	if final {
		out.StopTime = at
	}
	if r.cfg.IncludeUserLocation {
		out.UserLocation = record.location
	}
	if record.Vaulted {
		ids, ok, err := r.cfg.Vault.Get("cdr:" + record.ID)
		if err != nil || !ok {
			r.identityGap.Add(1)
		} else {
			out.IMSI, out.MSISDN, out.IMEISV = ids.IMSI, ids.MSISDN, ids.IMEISV
		}
	}
	encoded, err := out.Encode()
	if err != nil {
		return err
	}
	record.Emitting = &emission{Record: encoded, Final: final}
	if !final {
		record.Containers, record.RecordVolume, record.Opening = nil, 0, at
	}
	record.preparing = true
	return r.persistEmissionLocked(record)
}

// An append or sealing failure leaves the same prepared BER in memory. Retry
// the durable reservation before sending it to the file writer.
func (r *Recorder) persistEmissionLocked(record *openRecord) error {
	if err := r.appendLocked(journalRecord{Version: 1, Op: "meta", Meta: &r.meta}); err != nil {
		return err
	}
	if err := r.writeLocked(record); err != nil {
		return err
	}
	record.preparing = false
	return nil
}

// Stats snapshots the counters.
func (r *Recorder) Stats() Stats {
	records, files := r.writer.Counts()
	out := Stats{Records: records, Files: files, Partials: r.partials.Load(), Containers: r.containers.Load(),
		WriteFailures: r.writeFailures.Load(), QueryFailures: r.queryFailures.Load() + r.changeOverflows.Load(), IdentityGap: r.identityGap.Load()}
	r.mu.Lock()
	out.Open = uint64(len(r.byKey))
	r.mu.Unlock()
	return out
}

// Close completes the open file and the journal; Run must have returned.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var err error
	// A drained recorder can return to a predecessor: retain file and record
	// sequences in v1 metadata and retire private snapshots under the lock.
	if len(r.records) == 0 && r.privateFrames {
		err = r.compactLocked(false)
	}
	return errors.Join(err, r.writer.Close(), r.journal.Close())
}
