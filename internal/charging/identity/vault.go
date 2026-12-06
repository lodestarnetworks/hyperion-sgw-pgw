// Package identity keeps the raw subscriber identities that an operator chose
// to send to charging peers or write into charging records, for PDN
// connections that outlive a restart.
//
// IMSI, MSISDN and IMEI(SV) never appear in
// logs, metrics, events or the session WAL. The PGW-C sees them only while it
// handles a Create Session Request. Charging functions that must repeat them
// later (a RADIUS Accounting-Request Stop, a CDR) read them from this vault: a
// journal of AES-256-GCM sealed records, mode 0600, separate from the session
// WAL, keyed by an opaque charging reference. The key lives in its own
// operator-provided file. Nothing is stored when no identity-bearing field is
// enabled.
package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

// Identities are a subscriber's raw identities. They print and marshal as
// redacted so that a careless log line or JSON event cannot leak them.
// IPv4 and IPv6 are the UE address, kept here when an accounting record must
// repeat it next to the subscriber's records (never a UE address
// together with an identity in a log, metric, event or journal).
type Identities struct {
	IMSI   string
	MSISDN string
	IMEISV string
	IPv4   netip.Addr
	IPv6   netip.Prefix
}

func (Identities) String() string   { return "identity.Identities{redacted}" }
func (Identities) GoString() string { return "identity.Identities{redacted}" }

// MarshalJSON refuses: identities never travel as JSON.
func (Identities) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identity: subscriber identities are never marshalled")
}

// Empty reports whether no identity is held.
func (i Identities) Empty() bool {
	return i.IMSI == "" && i.MSISDN == "" && i.IMEISV == "" && !i.IPv4.IsValid() && !i.IPv6.IsValid()
}

// sealedPlain is the only clear-text form, and exists only inside Seal/Open.
type sealedPlain struct {
	IMSI   string       `json:"i,omitempty"`
	MSISDN string       `json:"m,omitempty"`
	IMEISV string       `json:"e,omitempty"`
	IPv4   netip.Addr   `json:"4,omitzero"`
	IPv6   netip.Prefix `json:"6,omitzero"`
}

type record struct {
	Version uint8  `json:"v"`
	Op      string `json:"op"`
	Key     string `json:"k"`
	Sealed  []byte `json:"s,omitempty"`
}

// Config locates the vault journal and its key.
type Config struct {
	// Path is the journal, such as STATE_FILE.identities.
	Path string
	// KeyFile holds the AES-256 key: 64 hexadecimal characters or 32 raw
	// bytes. It must be a regular file owned by this process's user with
	// mode 0600 or stricter.
	KeyFile string
	// Identity binds the journal to its owner, like every control journal.
	Identity []byte
	MaxBytes int64
}

// Vault is safe for concurrent use.
type Vault struct {
	mu            sync.Mutex
	aead          cipher.AEAD
	journal       *controlstate.Journal
	entries       map[string][]byte
	snapshotBytes int64
	closed        bool
}

const (
	magic      = "LSNIDV01"
	maxKey     = 256
	aadContext = "lodestar-charging-identity-v1\x00"
)

// Open replays the vault and checks that every record opens with the key, so
// a wrong key refuses to start instead of silently losing identities.
func Open(config Config) (*Vault, error) {
	key, err := readKey(config.KeyFile)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	v := &Vault{aead: aead, entries: make(map[string][]byte)}
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: config.Path, Magic: magic, Identity: config.Identity, MaxBytes: config.MaxBytes, MaxRecordBytes: 4 << 10,
	}, func(_ uint64, raw []byte) error {
		r, err := decodeRecord(raw)
		if err != nil {
			return err
		}
		switch r.Op {
		case "put":
			if _, err := v.open(r.Key, r.Sealed); err != nil {
				return errors.New("identity vault: a record does not open with the configured key")
			}
			v.entries[r.Key] = r.Sealed
		case "del":
			delete(v.entries, r.Key)
		default:
			return fmt.Errorf("identity vault: unknown record %q", r.Op)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	v.journal = journal
	for key, sealed := range v.entries {
		v.snapshotBytes += controlstate.DataFrameBytes(len(encodeRecord(record{Version: 1, Op: "put", Key: key, Sealed: sealed})))
	}
	if err := journal.Start(); err != nil {
		_ = journal.Close()
		return nil, err
	}
	return v, nil
}

func readKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("identity vault: a key file is required")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("identity vault key: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var state unix.Stat_t
	if err := unix.Fstat(fd, &state); err != nil {
		return nil, err
	}
	if state.Mode&unix.S_IFMT != unix.S_IFREG || state.Uid != uint32(os.Geteuid()) || state.Mode&0o077 != 0 {
		return nil, fmt.Errorf("identity vault key must be a regular file owned by uid %d with mode 0600 or stricter", os.Geteuid())
	}
	raw, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil {
		return nil, err
	}
	if len(raw) == 32 {
		return raw, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 64 {
		key, err := hex.DecodeString(string(trimmed))
		if err == nil {
			return key, nil
		}
	}
	return nil, errors.New("identity vault key must be 32 raw bytes or 64 hexadecimal characters")
}

func aad(key string) []byte { return append([]byte(aadContext), key...) }

func (v *Vault) seal(key string, ids Identities) ([]byte, error) {
	plain, err := json.Marshal(sealedPlain{IMSI: ids.IMSI, MSISDN: ids.MSISDN, IMEISV: ids.IMEISV, IPv4: ids.IPv4, IPv6: ids.IPv6})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return v.sealBytes(plain, aad(key))
}

// CDR state uses a separate authenticated domain from vault entries. The
// recorder owner distinguishes the SGW-C and PGW-C and their state identity.
func cdrAAD(owner []byte) []byte {
	return append([]byte("lodestar-cdr-journal-v2\x00"), owner...)
}

func (v *Vault) SealCDRState(owner, plain []byte) ([]byte, error) {
	return v.sealBytes(plain, cdrAAD(owner))
}

func (v *Vault) OpenCDRState(owner, sealed []byte) ([]byte, error) {
	return v.openBytes(sealed, cdrAAD(owner))
}

func (v *Vault) sealBytes(plain, associatedData []byte) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize(), v.aead.NonceSize()+len(plain)+v.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, plain, associatedData), nil
}

func (v *Vault) openBytes(sealed, associatedData []byte) ([]byte, error) {
	size := v.aead.NonceSize()
	if len(sealed) < size+v.aead.Overhead() {
		return nil, errors.New("identity vault: short record")
	}
	return v.aead.Open(nil, sealed[:size], sealed[size:], associatedData)
}

func (v *Vault) open(key string, sealed []byte) (Identities, error) {
	plain, err := v.openBytes(sealed, aad(key))
	if err != nil {
		return Identities{}, err
	}
	defer clear(plain)
	var decoded sealedPlain
	if err := json.Unmarshal(plain, &decoded); err != nil {
		return Identities{}, err
	}
	return Identities{IMSI: decoded.IMSI, MSISDN: decoded.MSISDN, IMEISV: decoded.IMEISV, IPv4: decoded.IPv4, IPv6: decoded.IPv6}, nil
}

func validKey(key string) bool { return key != "" && len(key) <= maxKey }

// Put stores the identities under key, durably, replacing any earlier ones.
// Empty identities store nothing.
func (v *Vault) Put(key string, ids Identities) error {
	if !validKey(key) {
		return errors.New("identity vault: invalid key")
	}
	if ids.Empty() {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return errors.New("identity vault is closed")
	}
	sealed, err := v.seal(key, ids)
	if err != nil {
		return err
	}
	raw := encodeRecord(record{Version: 1, Op: "put", Key: key, Sealed: sealed})
	if err := v.appendLocked(raw); err != nil {
		return err
	}
	if old, ok := v.entries[key]; ok {
		v.snapshotBytes -= controlstate.DataFrameBytes(len(encodeRecord(record{Version: 1, Op: "put", Key: key, Sealed: old})))
	}
	v.entries[key] = sealed
	v.snapshotBytes += controlstate.DataFrameBytes(len(raw))
	return nil
}

// Get returns the identities stored under key.
func (v *Vault) Get(key string) (Identities, bool, error) {
	v.mu.Lock()
	sealed, ok := v.entries[key]
	v.mu.Unlock()
	if !ok {
		return Identities{}, false, nil
	}
	ids, err := v.open(key, sealed)
	if err != nil {
		return Identities{}, false, err
	}
	return ids, true, nil
}

// Delete forgets key durably. The sealed bytes leave the file at the next
// compaction.
func (v *Vault) Delete(key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return errors.New("identity vault is closed")
	}
	old, ok := v.entries[key]
	if !ok {
		return nil
	}
	if err := v.appendLocked(encodeRecord(record{Version: 1, Op: "del", Key: key})); err != nil {
		return err
	}
	delete(v.entries, key)
	v.snapshotBytes -= controlstate.DataFrameBytes(len(encodeRecord(record{Version: 1, Op: "put", Key: key, Sealed: old})))
	return nil
}

func (v *Vault) appendLocked(raw []byte) error {
	if v.journal.NeedsCompaction(v.snapshotBytes, len(raw)) {
		records := make([][]byte, 0, len(v.entries))
		for key, sealed := range v.entries {
			records = append(records, encodeRecord(record{Version: 1, Op: "put", Key: key, Sealed: sealed}))
		}
		if err := v.journal.Compact(records); err != nil {
			return err
		}
	}
	return v.journal.Append(raw)
}

// Keys lists the stored keys, sorted.
func (v *Vault) Keys() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]string, 0, len(v.entries))
	for key := range v.entries {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// Len counts the stored entries.
func (v *Vault) Len() int {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.entries)
}

func (v *Vault) Close() error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	return v.journal.Close()
}

func encodeRecord(r record) []byte {
	raw, _ := json.Marshal(r)
	return raw
}

func decodeRecord(raw []byte) (record, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var r record
	if err := decoder.Decode(&r); err != nil {
		return record{}, err
	}
	if r.Version != 1 || !validKey(r.Key) {
		return record{}, errors.New("identity vault: invalid record")
	}
	return r, nil
}
