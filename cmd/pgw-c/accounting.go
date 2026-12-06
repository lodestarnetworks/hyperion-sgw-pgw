package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/radiusacct"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/radius"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// openIdentityVault opens STATE_FILE.identities when a charging function
// is configured to repeat raw identities. Nil otherwise.
func openIdentityVault(value config.PGWC, owner []byte) (*identity.Vault, error) {
	if value.ChargingIdentityKeyFile == "" {
		return nil, nil
	}
	vault, err := identity.Open(identity.Config{Path: value.StateFile + ".identities", KeyFile: value.ChargingIdentityKeyFile,
		Identity: controlstate.RoleIdentity(owner, "pgwc-charging-identities-v1"), MaxBytes: value.StateWALMaxBytes})
	if err != nil {
		return nil, fmt.Errorf("open charging identity vault: %w", err)
	}
	return vault, nil
}

// readSecretFile reads a RADIUS shared secret: a regular file of the service
// user or root that others cannot read, holding 16 to 4096 octets (RFC 2865
// section 3); one trailing newline or CRLF is dropped. Systemd credentials
// (/run/credentials/UNIT/...) qualify.
func readSecretFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var state unix.Stat_t
	if err := unix.Fstat(fd, &state); err != nil {
		return nil, err
	}
	if state.Mode&unix.S_IFMT != unix.S_IFREG || state.Uid != uint32(os.Geteuid()) && state.Uid != 0 || state.Mode&0o027 != 0 {
		return nil, fmt.Errorf("%s must be a regular file of uid %d or root, not writable by its group and closed to others", path, os.Geteuid())
	}
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return nil, err
	}
	if len(raw) > 4096 {
		return nil, fmt.Errorf("%s exceeds 4096 bytes", path)
	}
	secret := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(secret) < 16 {
		return nil, fmt.Errorf("%s must hold a shared secret of at least 16 bytes", path)
	}
	return secret, nil
}

// readAccountingSecrets reads the shared secret of every accounting
// target, so that check-config fails on a missing or open secret.
func readAccountingSecrets(value config.PGWC) ([][]byte, error) {
	if value.RadiusAccounting == nil {
		return nil, nil
	}
	targets := value.RadiusAccounting.Targets()
	secrets := make([][]byte, 0, len(targets))
	for _, target := range targets {
		secret, err := readSecretFile(target.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("radius_accounting secret: %w", err)
		}
		secrets = append(secrets, secret)
	}
	return secrets, nil
}

// accounting connects RADIUS accounting to the gateway: observer of PDN
// starts and ends, and usage queries through the gateway once it exists.
type accounting struct {
	manager *radiusacct.Manager
	client  *radius.Client
	gateway atomic.Pointer[gateway.Gateway]
}

var _ gateway.ChargingObserver = (*accounting)(nil)

// openAccounting starts RADIUS accounting with the secrets parseConfig read
// (read again when nil).
func openAccounting(value config.PGWC, owner []byte, vault *identity.Vault, recovered []session.Session, secrets [][]byte) (*accounting, error) {
	if value.RadiusAccounting == nil {
		return nil, nil
	}
	r := *value.RadiusAccounting
	if secrets == nil {
		var err error
		if secrets, err = readAccountingSecrets(value); err != nil {
			return nil, err
		}
	}
	targets := r.Targets()
	if len(secrets) != len(targets) {
		return nil, errors.New("radius_accounting: a shared secret per server is required")
	}
	servers := make([]radius.Server, 0, len(targets))
	for index, target := range targets {
		servers = append(servers, radius.Server{Address: netip.MustParseAddrPort(target.Address), Secret: secrets[index]})
	}
	var bind netip.Addr
	if r.BindIP != "" {
		bind = netip.MustParseAddr(r.BindIP)
	}
	client, err := radius.NewClient(radius.ClientConfig{Servers: servers, Bind: bind, Timeout: r.RequestTimeout(), Attempts: r.Attempts})
	if err != nil {
		return nil, err
	}
	a := &accounting{client: client}
	apns := make(map[string]bool, len(r.APNs))
	for _, apn := range r.APNs {
		apns[apn] = true
	}
	userName := radiusacct.UserName(r.UserName)
	live := make([]radiusacct.LivePDN, 0, len(recovered))
	for _, s := range recovered {
		live = append(live, radiusacct.LivePDN{CPSEID: s.PFCPControlSEID, ChargingID: session.EffectiveChargingID(s.ChargingID, s.PGWUser.TEID)})
	}
	if r.NeedsIdentities() && vault == nil {
		client.Close()
		return nil, errors.New("radius_accounting identity attributes need charging_identity_key_file")
	}
	journalPath := ""
	if value.StateFile != "" {
		journalPath = value.StateFile + ".acct"
	}
	var nasIP netip.Addr
	if r.NASIPAddress != "" {
		nasIP = netip.MustParseAddr(r.NASIPAddress)
	}
	manager, err := radiusacct.Open(radiusacct.Config{
		Client: client, NASIPAddress: nasIP, NASIdentifier: r.NASIdentifier, APNs: apns,
		SessionOnly: r.SessionOnly(), SessionKey: []byte(value.SubscriberSalt),
		InterimInterval: r.Interim(), UserName: userName, SendIMSI: r.SendIMSI, SendMSISDN: r.SendMSISDN, SendIMEISV: r.SendIMEISV,
		SendUserLocation: r.SendUserLocation, SendUEAddress: r.SendUEAddress, Vault: vault,
		JournalPath: journalPath, JournalIdentity: controlstate.RoleIdentity(owner, "pgwc-radius-accounting-v1"),
		JournalMaxBytes: value.StateWALMaxBytes,
	}, a, live)
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("open RADIUS accounting journal: %w", err)
	}
	a.manager = manager
	return a, nil
}

func (a *accounting) close() error {
	return errors.Join(a.manager.Close(), a.client.Close())
}

func (a *accounting) start(ctx context.Context, g *gateway.Gateway) func() {
	a.gateway.Store(g)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); a.manager.Run(ctx) }()
	return func() { cancel(); <-done }
}

func (a *accounting) QueryUsage(ctx context.Context, cpSEID uint64) error {
	g := a.gateway.Load()
	if g == nil {
		return errors.New("radiusacct: gateway not started")
	}
	return g.QueryUsage(ctx, cpSEID)
}

func (a *accounting) PDNStarted(pdn gateway.PDNCharging, ids identity.Identities) {
	a.manager.Started(radiusacct.PDN{ID: pdn.ID, CPSEID: pdn.CPSEID, ChargingID: pdn.ChargingID, APN: pdn.APN, EBI: pdn.EBI, PDNType: pdn.PDNType,
		SubscriberKey: pdn.SubscriberKey, IPv4: pdn.IPv4, IPv6: pdn.IPv6, SGW: pdn.SGW, PGW: pdn.PGW, RAT: pdn.RAT,
		ServingPLMN: pdn.ServingPLMN, TimeZone: pdn.TimeZone, UserLocationInfo: pdn.UserLocationInfo, Started: pdn.Started}, ids)
}

func (a *accounting) PDNEnded(cpSEID uint64) { a.manager.Ended(cpSEID, radius.TerminateUserRequest) }

func (a *accounting) usage(cpSEID uint64, reports []usagereport.Report) {
	a.manager.Usage(cpSEID, reports)
}

// withAccounting exports accounting counters to /metrics and the NOC model
// (pgwc.radiusAccounting).
func (r runtimeConfig) withAccounting(snapshot pgwapi.Snapshot, apn string) pgwapi.Snapshot {
	if r.accounting == nil {
		return snapshot
	}
	stats := r.accounting.manager.Stats()
	labels := func(extra ...string) map[string]string {
		out := map[string]string{"node": "pgw-c", "apn": apn}
		for i := 0; i+1 < len(extra); i += 2 {
			out[extra[i]] = extra[i+1]
		}
		return out
	}
	if snapshot.Restoration != nil {
		snapshot.Restoration.RadiusAccounting = &telemetry.PGWCRadiusAccounting{
			Acknowledged: stats.Acknowledged(), Unconfirmed: stats.Unconfirmed, QueueDrops: stats.Drops,
			Servers: uint64(len(r.value.RadiusAccounting.Targets())), ServersUp: uint64(stats.Client.ServersUp),
			Sessions: stats.Sessions, Pending: stats.Pending, Starts: stats.Starts, Interims: stats.Interims, Stops: stats.Stops,
			Failures: stats.Failed, IdentityMissing: stats.IdentityMissing,
		}
	}
	metrics := []pgwapi.Metric{
		// The three counters of the earlier Start/Stop-only client keep
		// their names and meaning.
		{Name: "lodestar_pgw_radius_accounting_acknowledged_total", Type: "counter", Labels: labels(), Value: float64(stats.Acknowledged()),
			Help: "Accounting events confirmed by an authenticated collector response."},
		{Name: "lodestar_pgw_radius_accounting_unconfirmed_total", Type: "counter", Labels: labels(), Value: float64(stats.Unconfirmed),
			Help: "Accounting events without an authenticated response after bounded retries; they stay journaled and are sent again."},
		{Name: "lodestar_pgw_radius_accounting_queue_drops_total", Type: "counter", Labels: labels(), Value: float64(stats.Drops),
			Help: "Accounting events dropped because the local journal could not take them."},
		{Name: "lodestar_pgw_radius_accounting_servers_up", Type: "gauge", Labels: labels(), Value: float64(stats.Client.ServersUp),
			Help: "Configured RADIUS accounting servers not marked dead after failing every attempt."},
		{Name: "lodestar_pgw_radius_accounting_sessions", Type: "gauge", Labels: labels(), Value: float64(stats.Sessions),
			Help: "PDN connections with open RADIUS accounting."},
		{Name: "lodestar_pgw_radius_accounting_pending_records", Type: "gauge", Labels: labels(), Value: float64(stats.Pending),
			Help: "Accounting-Requests journaled but not yet acknowledged by any server."},
		{Name: "lodestar_pgw_radius_accounting_failures_total", Type: "counter", Labels: labels(), Value: float64(stats.Failed),
			Help: "Accounting-Requests no server answered after every retransmission; they are retried."},
		{Name: "lodestar_pgw_radius_accounting_identity_missing_total", Type: "counter", Labels: labels(), Value: float64(stats.IdentityMissing),
			Help: "Accounting records sent without an enabled identity because the identity vault could not provide it."},
		{Name: "lodestar_pgw_radius_accounting_usage_queries_total", Type: "counter", Labels: labels(), Value: float64(stats.Queries),
			Help: "PGW-U usage queries made for Interim-Updates."},
	}
	for _, record := range []struct {
		name  string
		value uint64
	}{{"start", stats.Starts}, {"interim", stats.Interims}, {"stop", stats.Stops}} {
		metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_radius_accounting_records_total", Type: "counter", Labels: labels("status", record.name),
			Help: "Accounting-Requests acknowledged by a server, by Acct-Status-Type.", Value: float64(record.value)})
	}
	for _, request := range []struct {
		name  string
		value uint64
	}{{"sent", stats.Client.Requests}, {"answered", stats.Client.Responses}, {"retransmitted", stats.Client.Retransmissions},
		{"failover", stats.Client.Failovers}, {"bad_response", stats.Client.BadResponses}} {
		metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_radius_accounting_requests_total", Type: "counter", Labels: labels("result", request.name),
			Help: "RADIUS accounting transmissions; bad_response counts answers that did not authenticate.", Value: float64(request.value)})
	}
	snapshot.Metrics = append(snapshot.Metrics, metrics...)
	return snapshot
}
