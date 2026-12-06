package s6b

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// The normal PDN WAL contains only the locally generated Diameter Session-Id.
// The separate 0600 ledger holds the encrypted NAI needed for STR and RAR,
// including after restart. No record contains a UE address or a bearer.
type binding struct {
	ID    string
	NAI   string
	APN   string
	PGW   netip.Addr
	Work  string
	Cause gateway.AccessTerminationCause
}

const (
	workClose  = "terminate"
	workReauth = "reauthorize"
	workAbort  = "release"
	workForget = "forget"
)

type ledger struct {
	aead          cipher.AEAD
	journal       *controlstate.Journal
	rows          map[string]binding
	snapshotBytes int64
}

func openLedger(c config.S6bPeer, path string, limit int64, identity, key []byte, active []session.Session, strict bool) (*ledger, error) {
	block, err := aes.NewCipher(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("s6b: invalid binding key")
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	l := &ledger{aead: aead, rows: make(map[string]binding)}
	// Keep previous sessions bound to the same AAA identities, home realm,
	// PGW and decryption key even if their server's transport address changes.
	owner, _ := json.Marshal([]string{c.OriginHost, c.OriginRealm, c.PeerHost, c.PeerRealm, c.HomePLMN})
	h := sha256.New()
	h.Write(identity)
	h.Write(owner)
	h.Write(key)
	existingOnly := strict
	for _, s := range active {
		if s.AAASessionID != "" {
			existingOnly = true
			break
		}
	}
	l.journal, err = controlstate.OpenReplay(controlstate.Config{Path: path, Magic: "LSNS6B01", Identity: h.Sum(nil), MaxBytes: limit, MaxRecordBytes: 2048, ExistingOnly: existingOnly, StrictTail: strict}, func(_ uint64, encoded []byte) error {
		raw, e := aead.Open(nil, nil, encoded, nil)
		if e != nil {
			return errors.New("s6b: could not authenticate private binding state")
		}
		var b binding
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if e := d.Decode(&b); e != nil || b.ID == "" || b.NAI == "" || b.APN == "" || !b.PGW.IsValid() {
			return errors.New("s6b: invalid private binding state")
		}
		l.apply(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*ledger, error) { l.journal.Close(); return nil, e }
	serving := make(map[string]bool)
	for _, s := range active {
		if s.AAASessionID != "" {
			b, ok := l.rows[s.AAASessionID]
			if !ok || b.APN != s.APN || b.PGW != s.PGWControl.IP || b.Work == workClose {
				return fail(errors.New("s6b: PDN state does not match private AAA bindings"))
			}
			serving[s.AAASessionID] = true
		}
	}
	if strict {
		return l, nil
	}
	if err = l.journal.Start(); err != nil {
		return fail(err)
	}
	for id, b := range l.rows {
		if !serving[id] && b.Work != workClose {
			if b.Work == workAbort {
				b.Cause = gateway.AccessAdministrative
			} else {
				b.Cause = gateway.AccessLogout
			}
			b.Work = workClose
			if err := l.write(b); err != nil {
				return fail(err)
			}
		}
	}
	return l, nil
}
func (l *ledger) encode(b binding) []byte {
	raw, _ := json.Marshal(b)
	return l.aead.Seal(nil, nil, raw, nil)
}
func (l *ledger) bytes(b binding) int64 {
	raw, _ := json.Marshal(b)
	return controlstate.DataFrameBytes(len(raw) + l.aead.Overhead())
}
func (l *ledger) apply(b binding) {
	if old, ok := l.rows[b.ID]; ok {
		l.snapshotBytes -= l.bytes(old)
	}
	if b.Work == workForget {
		delete(l.rows, b.ID)
		return
	}
	l.rows[b.ID] = b
	l.snapshotBytes += l.bytes(b)
}
func (l *ledger) write(b binding) error {
	raw := l.encode(b)
	if l.journal.NeedsCompaction(l.snapshotBytes, len(raw)) {
		snapshot := make([][]byte, 0, len(l.rows))
		for _, row := range l.rows {
			snapshot = append(snapshot, l.encode(row))
		}
		if err := l.journal.Compact(snapshot); err != nil {
			return err
		}
	}
	if err := l.journal.Append(raw); err != nil {
		return err
	}
	l.apply(b)
	return nil
}
