package radiusacct

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/radius"
)

const secret = "accounting-secret"

type server struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	packets []radius.Packet
	silent  atomic.Bool
	got     chan radius.Packet
}

func startServer(t *testing.T) *server {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &server{conn: conn, got: make(chan radius.Packet, 64)}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buffer[:n]...)
			if s.silent.Load() || !radius.VerifyRequest(raw, []byte(secret)) {
				continue
			}
			packet, err := radius.Decode(raw)
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.packets = append(s.packets, packet)
			s.mu.Unlock()
			var authenticator [16]byte
			copy(authenticator[:], raw[4:20])
			response, _ := radius.EncodeResponse(radius.Packet{Code: radius.CodeAccountingResponse, Identifier: packet.Identifier}, authenticator, []byte(secret))
			conn.WriteToUDPAddrPort(response, from)
			s.got <- packet
		}
	}()
	return s
}

func (s *server) next(t *testing.T) radius.Packet {
	t.Helper()
	select {
	case p := <-s.got:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no accounting request")
		return radius.Packet{}
	}
}

func value(t *testing.T, p radius.Packet, typ, vendorType uint8) []byte {
	t.Helper()
	a, ok := p.Find(typ, vendorType)
	if !ok {
		return nil
	}
	return a.Value
}

func integer(t *testing.T, p radius.Packet, typ uint8) uint32 {
	t.Helper()
	raw := value(t, p, typ, 0)
	if len(raw) != 4 {
		t.Fatalf("attribute %d = %x", typ, raw)
	}
	return binary.BigEndian.Uint32(raw)
}

type control struct {
	mu      sync.Mutex
	manager *Manager
	octets  uint64
	queries atomic.Int32
}

func (c *control) QueryUsage(_ context.Context, cpSEID uint64) error {
	c.queries.Add(1)
	c.mu.Lock()
	manager, octets := c.manager, c.octets
	c.mu.Unlock()
	manager.Usage(cpSEID, []usagereport.Report{{CPSEID: cpSEID, URRID: 1, UplinkBytes: octets, DownlinkBytes: octets, UplinkPackets: 1, DownlinkPackets: 1}})
	return nil
}

func newManager(t *testing.T, dir string, srv *server, ctl *control, cfg Config, live []LivePDN) (*Manager, func()) {
	t.Helper()
	client, err := radius.NewClient(radius.ClientConfig{Servers: []radius.Server{{Address: srv.conn.LocalAddr().(*net.UDPAddr).AddrPort(), Secret: []byte(secret)}},
		Timeout: 200 * time.Millisecond, Attempts: 2, DeadTime: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Client, cfg.NASIPAddress, cfg.NASIdentifier = client, netip.MustParseAddr("10.0.0.2"), "pgw-c-test"
	cfg.JournalPath, cfg.JournalIdentity, cfg.JournalMaxBytes = filepath.Join(dir, "pgw-c.acct"), []byte("pgw-c-acct-test"), 1<<20
	cfg.RetryMax = 300 * time.Millisecond
	m, err := Open(cfg, ctl, live)
	if err != nil {
		t.Fatal(err)
	}
	ctl.mu.Lock()
	ctl.manager = m
	ctl.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	return m, func() { cancel(); <-done; m.Close(); client.Close() }
}

func pdn() PDN {
	return PDN{CPSEID: 1, ChargingID: 0x0a0b0c0d, APN: "internet", EBI: 5, PDNType: 1, SubscriberKey: "salted-key",
		IPv4: netip.MustParseAddr("10.45.0.2"), SGW: netip.MustParseAddr("10.0.0.1"), PGW: netip.MustParseAddr("10.0.0.2"),
		RAT: 6, ServingPLMN: "00101", TimeZone: []byte{0x40, 0}, UserLocationInfo: []byte{0x18, 1, 2, 3}, Started: time.Now()}
}

// TS 29.061 clause 16.3 and RFC 2866: Start, then Stop with the volumes the
// PGW-U reported (gigawords above 2^32), without identities or the UE
// address by default.
func TestStartAndStopCarryVolumesPseudonymously(t *testing.T) {
	srv := startServer(t)
	dir := t.TempDir()
	m, stop := newManager(t, dir, srv, &control{}, Config{}, nil)
	defer stop()
	m.Started(pdn(), identity.Identities{IMSI: "001010123456789", MSISDN: "447700900123"})
	start := srv.next(t)
	if integer(t, start, radius.AttrAcctStatusType) != radius.StatusStart || string(value(t, start, radius.AttrUserName, 0)) != "salted-key" ||
		value(t, start, radius.AttrFramedIPAddress, 0) != nil ||
		!bytes.Equal(value(t, start, radius.AttrVendorSpecific, radius.VSAChargingID), []byte{0x0a, 0x0b, 0x0c, 0x0d}) ||
		string(value(t, start, radius.AttrCalledStationID, 0)) != "internet" {
		t.Fatalf("Start %+v", start)
	}
	for _, private := range []uint8{radius.VSAIMSI, radius.VSAIMEISV, radius.VSAUserLocationInfo} {
		if value(t, start, radius.AttrVendorSpecific, private) != nil {
			t.Fatalf("Start carried private 3GPP attribute %d", private)
		}
	}
	if value(t, start, radius.AttrCallingStationID, 0) != nil {
		t.Fatal("Start carried the MSISDN")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.acct")); err != nil || bytes.Contains(raw, []byte("10.45.0.2")) {
		t.Fatalf("accounting journal holds the UE address: %v", err)
	}
	m.Usage(1, []usagereport.Report{
		{URRID: 1, UplinkBytes: 5 << 30, DownlinkBytes: 7, UplinkPackets: 10, DownlinkPackets: 3},
		{URRID: charging.QuotaURRBase, UplinkBytes: 1 << 40, DownlinkBytes: 1 << 40},
	})
	m.Ended(1, radius.TerminateUserRequest)
	stopPacket := srv.next(t)
	if integer(t, stopPacket, radius.AttrAcctStatusType) != radius.StatusStop || integer(t, stopPacket, radius.AttrAcctInputOctets) != uint32((5<<30)&0xffffffff) ||
		integer(t, stopPacket, radius.AttrAcctInputGigawords) != 1 || integer(t, stopPacket, radius.AttrAcctOutputOctets) != 7 ||
		value(t, stopPacket, radius.AttrAcctOutputGiga, 0) != nil || integer(t, stopPacket, radius.AttrAcctInputPackets) != 10 ||
		integer(t, stopPacket, radius.AttrAcctTerminateCause) != radius.TerminateUserRequest ||
		string(value(t, stopPacket, radius.AttrAcctSessionID, 0)) != string(value(t, start, radius.AttrAcctSessionID, 0)) {
		t.Fatalf("Stop %+v", stopPacket)
	}
	deadline := time.Now().Add(2 * time.Second)
	for m.Stats().Pending != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if stats := m.Stats(); stats.Starts != 1 || stats.Stops != 1 || stats.Sessions != 0 || stats.Pending != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// TS 29.061 clause 16.3.2: Interim-Update carries the volume so far, taken
// from the PGW-U just before.
func TestInterimUpdateQueriesTheUsage(t *testing.T) {
	srv := startServer(t)
	ctl := &control{octets: 1000}
	m, stop := newManager(t, t.TempDir(), srv, ctl, Config{InterimInterval: time.Second}, nil)
	defer stop()
	m.Started(pdn(), identity.Identities{})
	srv.next(t)
	interim := srv.next(t)
	if integer(t, interim, radius.AttrAcctStatusType) != radius.StatusInterim || integer(t, interim, radius.AttrAcctInputOctets) < 1000 || ctl.queries.Load() == 0 {
		t.Fatalf("Interim %+v queries %d", interim, ctl.queries.Load())
	}
}

// With the operator's switches, the IMSI, MSISDN and IMEISV come from the
// sealed vault, never from the accounting journal, and leave the vault
// after the Stop.
func TestIdentitiesComeFromTheVault(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := identity.Open(identity.Config{Path: filepath.Join(dir, "identities"), KeyFile: key, Identity: []byte("test"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	srv := startServer(t)
	m, stop := newManager(t, dir, srv, &control{}, Config{UserName: UserNameIMSI, SendIMSI: true, SendMSISDN: true, SendIMEISV: true, SendUserLocation: true, Vault: vault}, nil)
	defer stop()
	m.Started(pdn(), identity.Identities{IMSI: "001010123456789", MSISDN: "447700900123", IMEISV: "3534490201234567"})
	start := srv.next(t)
	if string(value(t, start, radius.AttrUserName, 0)) != "001010123456789" || string(value(t, start, radius.AttrVendorSpecific, radius.VSAIMSI)) != "001010123456789" ||
		string(value(t, start, radius.AttrCallingStationID, 0)) != "447700900123" || string(value(t, start, radius.AttrVendorSpecific, radius.VSAIMEISV)) != "3534490201234567" ||
		!bytes.Equal(value(t, start, radius.AttrVendorSpecific, radius.VSAUserLocationInfo), []byte{0x18, 1, 2, 3}) {
		t.Fatalf("Start identities %+v", start)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.acct"))
	if err != nil || bytes.Contains(raw, []byte("001010123456789")) || bytes.Contains(raw, []byte("447700900123")) {
		t.Fatalf("accounting journal holds an identity: %v", err)
	}
	if vault.Len() != 1 {
		t.Fatalf("vault entries %d", vault.Len())
	}
	m.Ended(1, radius.TerminateUserRequest)
	srv.next(t)
	deadline := time.Now().Add(2 * time.Second)
	for vault.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if vault.Len() != 0 {
		t.Fatal("identities kept after the Stop")
	}
	if _, err := Open(Config{Client: &radius.Client{}, SendIMSI: true}, &control{}, nil); err == nil {
		t.Fatal("identity attributes without a vault")
	}
}

// Records are durable: a Start the servers never acknowledged is sent after
// a restart, and an account whose PDN did not survive gets a Stop.
func TestRecordsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	srv := startServer(t)
	srv.silent.Store(true)
	m, stop := newManager(t, dir, srv, &control{}, Config{}, nil)
	m.Started(pdn(), identity.Identities{})
	time.Sleep(300 * time.Millisecond)
	stop()
	srv.silent.Store(false)
	_, stopAgain := newManager(t, dir, srv, &control{}, Config{}, []LivePDN{{CPSEID: 1, ChargingID: 0x0a0b0c0d}})
	start := srv.next(t)
	if integer(t, start, radius.AttrAcctStatusType) != radius.StatusStart {
		t.Fatalf("replayed Start %+v", start)
	}
	stopAgain()
	_, stopGone := newManager(t, dir, srv, &control{}, Config{}, nil)
	defer stopGone()
	// A Start whose answer raced the shutdown is sent again first: RADIUS
	// accounting is at least once, and servers match on Acct-Session-Id.
	lost := srv.next(t)
	for integer(t, lost, radius.AttrAcctStatusType) == radius.StatusStart {
		lost = srv.next(t)
	}
	if integer(t, lost, radius.AttrAcctStatusType) != radius.StatusStop || integer(t, lost, radius.AttrAcctTerminateCause) != radius.TerminateLostService {
		t.Fatalf("Stop after restart %+v", lost)
	}
}

// The UE address goes out only with send_ue_address. It waits in the sealed
// vault, never in the accounting journal, so a Stop sent after a restart
// still carries it, and it leaves the vault with the Stop.
func TestUEAddressOnlyWithTheSwitch(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("cd", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := identity.Open(identity.Config{Path: filepath.Join(dir, "identities"), KeyFile: key, Identity: []byte("test"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	srv := startServer(t)
	cfg := Config{SendUEAddress: true, Vault: vault}
	m, stop := newManager(t, dir, srv, &control{}, cfg, nil)
	p := pdn()
	p.PDNType, p.IPv6 = 3, netip.MustParsePrefix("2001:db8:1:2::/64")
	m.Started(p, identity.Identities{IMSI: "001010123456789"})
	start := srv.next(t)
	if !bytes.Equal(value(t, start, radius.AttrFramedIPAddress, 0), []byte{10, 45, 0, 2}) || value(t, start, radius.AttrFramedIPv6Prefix, 0) == nil {
		t.Fatalf("Start without the UE address %+v", start)
	}
	stop()
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.acct"))
	if err != nil || bytes.Contains(raw, []byte("10.45.0.2")) || bytes.Contains(raw, []byte("2001:db8:1:2")) {
		t.Fatalf("accounting journal holds the UE address: %v", err)
	}
	if vault.Len() != 1 {
		t.Fatalf("vault entries %d", vault.Len())
	}
	// The PDN did not survive the restart: its Stop comes from the journal
	// and the address from the vault.
	_, stopAgain := newManager(t, dir, srv, &control{}, cfg, nil)
	defer stopAgain()
	lost := srv.next(t)
	for integer(t, lost, radius.AttrAcctStatusType) == radius.StatusStart {
		lost = srv.next(t)
	}
	if integer(t, lost, radius.AttrAcctStatusType) != radius.StatusStop || !bytes.Equal(value(t, lost, radius.AttrFramedIPAddress, 0), []byte{10, 45, 0, 2}) {
		t.Fatalf("Stop after restart %+v", lost)
	}
	deadline := time.Now().Add(2 * time.Second)
	for vault.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if vault.Len() != 0 {
		t.Fatal("UE address kept after the Stop")
	}
	if _, err := Open(Config{Client: &radius.Client{}, SendUEAddress: true}, &control{}, nil); err == nil {
		t.Fatal("UE address without a vault")
	}
}

// The collector form keeps the earlier Start/Stop-only client's contract:
// Start and Stop, each with exactly Acct-Status-Type, Acct-Session-Id,
// NAS-Identifier and Event-Timestamp, and no Interim-Update.
func TestSessionOnlySendsStartAndStop(t *testing.T) {
	srv := startServer(t)
	key := []byte("fixture pseudonym salt")
	m, stop := newManager(t, t.TempDir(), srv, &control{octets: 10}, Config{SessionOnly: true, SessionKey: key, InterimInterval: time.Second}, nil)
	defer stop()
	p := pdn()
	p.ID = 91
	m.Started(p, identity.Identities{IMSI: "001010123456789"})
	start := srv.next(t)
	want := SessionID(key, "pgw-c-test", 91, p.Started)
	check := func(packet radius.Packet, status uint32) {
		t.Helper()
		if len(packet.Attributes) != 4 || integer(t, packet, radius.AttrAcctStatusType) != status ||
			string(value(t, packet, radius.AttrAcctSessionID, 0)) != want || len(want) != 32 ||
			string(value(t, packet, radius.AttrNASIdentifier, 0)) != "pgw-c-test" || len(value(t, packet, radius.AttrEventTimestamp, 0)) != 4 {
			t.Fatalf("status %d: %+v", status, packet)
		}
	}
	check(start, radius.StatusStart)
	if integer(t, start, radius.AttrEventTimestamp) != uint32(p.Started.Unix()) {
		t.Fatal("Start is not stamped with the PDN's creation")
	}
	select {
	case extra := <-srv.got:
		t.Fatalf("Interim-Update in the collector form: %+v", extra)
	case <-time.After(1500 * time.Millisecond):
	}
	m.Ended(1, radius.TerminateUserRequest)
	check(srv.next(t), radius.StatusStop)
}

// Ported from the Start/Stop-only client: the Acct-Session-Id is the same
// after a restart or a shared-secret change, and differs per NAS and per
// PDN generation.
func TestSessionIDStableAcrossRestartAndSecretRotation(t *testing.T) {
	now := time.Now().UTC()
	key := []byte("long-lived namespace fixture")
	start := SessionID(key, "test-a", 3, now)
	if len(start) != 32 || start != SessionID(key, "test-a", 3, now) {
		t.Fatal("the Stop cannot correlate after a restart")
	}
	if start == SessionID(key, "test-b", 3, now) {
		t.Fatal("independent NAS collision")
	}
	if start == SessionID(key, "test-a", 3, now.Add(time.Second)) {
		t.Fatal("a reallocated PDN generation collided")
	}
}

// A delivery round no server answers counts as unconfirmed and the record
// is sent again; a record the journal cannot take counts as dropped.
func TestUnconfirmedRoundsAndDrops(t *testing.T) {
	srv := startServer(t)
	srv.silent.Store(true)
	m, stop := newManager(t, t.TempDir(), srv, &control{}, Config{}, nil)
	defer stop()
	m.Started(pdn(), identity.Identities{})
	deadline := time.Now().Add(3 * time.Second)
	for m.Stats().Unconfirmed == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	srv.silent.Store(false)
	if start := srv.next(t); integer(t, start, radius.AttrAcctStatusType) != radius.StatusStart {
		t.Fatalf("resent Start %+v", start)
	}
	deadline = time.Now().Add(3 * time.Second)
	for m.Stats().Acknowledged() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stats := m.Stats(); stats.Unconfirmed == 0 || stats.Acknowledged() != 1 || stats.Drops != 0 {
		t.Fatalf("stats %+v", stats)
	}
	m.mu.Lock()
	_ = m.journal.Close()
	m.mu.Unlock()
	other := pdn()
	other.CPSEID = 2
	m.Started(other, identity.Identities{})
	if stats := m.Stats(); stats.Drops != 1 || stats.Sessions != 1 {
		t.Fatalf("stats after a refused record %+v", stats)
	}
}

// A PGW-C without durable session state (no state_file) may use the
// collector form: its records live in memory and are still sent.
func TestAccountingWithoutJournal(t *testing.T) {
	srv := startServer(t)
	client, err := radius.NewClient(radius.ClientConfig{Servers: []radius.Server{{Address: srv.conn.LocalAddr().(*net.UDPAddr).AddrPort(), Secret: []byte(secret)}},
		Timeout: 200 * time.Millisecond, Attempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	m, err := Open(Config{Client: client, NASIdentifier: "pgw-c-test", SessionOnly: true, SessionKey: []byte("salt")}, &control{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done; m.Close() }()
	m.Started(pdn(), identity.Identities{})
	if start := srv.next(t); integer(t, start, radius.AttrAcctStatusType) != radius.StatusStart {
		t.Fatalf("Start %+v", start)
	}
	m.Ended(1, radius.TerminateUserRequest)
	if stop := srv.next(t); integer(t, stop, radius.AttrAcctStatusType) != radius.StatusStop {
		t.Fatalf("Stop %+v", stop)
	}
}
