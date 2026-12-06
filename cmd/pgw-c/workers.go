package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/policyapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type workerRuntime struct {
	plane     gateway.Worker
	client    *pfcpclient.Client
	admission sync.RWMutex
	ready     atomic.Bool
}

func (w *workerRuntime) admit() (func(), bool) {
	if !w.admission.TryRLock() {
		return nil, false
	}
	if !w.ready.Load() {
		w.admission.RUnlock()
		return nil, false
	}
	return w.admission.RUnlock, true
}

// Disallow new operations while the owner's WAL is being reconciled. An
// unavailable peer cannot stall session creation on other workers.
func (w *workerRuntime) maintain(ctx context.Context, r runtimeConfig, g *gateway.Gateway, logger *slog.Logger) {
	tick := time.NewTicker(r.heartbeatInterval)
	defer tick.Stop()
	call := func(fn func(context.Context) error) error {
		c, cancel := context.WithTimeout(ctx, r.procedureTimeout)
		defer cancel()
		return fn(c)
	}
	for ctx.Err() == nil {
		if w.ready.Load() {
			if err := call(w.client.Heartbeat); err != nil {
				w.admission.Lock()
				w.ready.Store(false)
				w.client.MarkUnavailable()
				w.admission.Unlock()
				logger.Warn("PGW-U heartbeat failed", "worker", w.plane.UserIP, "error", err)
			}
		}
		if !w.ready.Load() {
			err := call(w.client.Associate)
			if err == nil || errors.Is(err, pfcpclient.ErrPeerRestarted) {
				_, err = g.ReconcileAssociation(ctx, w.plane.UserIP, w.client.CompleteReconciliation)
			}
			if err == nil {
				w.ready.Store(true)
				logger.Info("PGW-U ready for sessions", "worker", w.plane.UserIP)
			} else {
				w.client.MarkUnavailable()
				logger.Warn("PGW-U pending association or reconciliation", "worker", w.plane.UserIP, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runWorkers(parent context.Context, r runtimeConfig, logger *slog.Logger, store *session.Store, recovered []session.Session, wal *session.WAL, identity []byte, counter uint8, profiles []gateway.APNProfile) (result error) {
	v := r.value
	started := pfcpassociation.RecoveryTimeStamp(time.Now())
	if err := pfcpassociation.WaitForRecoveryTimeStamp(parent, started); err != nil {
		return err
	}
	workers := make([]*workerRuntime, 0, len(v.Workers))
	var planes []gateway.Worker
	owners := make(map[netip.Addr]*workerRuntime, len(v.Workers))
	pfcpCfg := pfcptransport.DefaultConfig()
	pfcpCfg.DSCP = v.PFCPDSCP
	pfcpCfg.RetransmitTimeout = r.retransmit
	pfcpCfg.MaxRetransmits = v.MaxRetransmits
	defer func() {
		for _, w := range workers {
			result = errors.Join(result, w.client.Close())
		}
	}()
	for _, definition := range v.Workers {
		userIP := netip.MustParseAddr(definition.PGWUUserIP)
		pool, prefixPool, err := newPDNPools(definition.UEPoolPrefix, definition.UEGateway, definition.UEIPv6PoolPrefix, v.MaxSessions)
		if err != nil {
			return err
		}
		ledger := usagereport.LedgerConfig{Identity: append(append([]byte{}, identity...), []byte("\x00pgwc-worker-usage-v1:"+userIP.String())...), MaxBytes: v.StateWALMaxBytes}
		if v.StateFile != "" {
			ledger.Path = v.StateFile + ".usage." + userIP.String()
		}
		client, err := pfcpclient.New(pfcpclient.Config{
			OnPathReport: logPathReport(logger, userIP),
			QCIDSCP:      v.QCIDSCP,
			Listen:       netip.MustParseAddrPort(definition.PFCPListen), Advertise: netip.MustParseAddr(definition.PFCPAdvertise),
			Remote: netip.MustParseAddrPort(definition.PFCPRemote), StartedAt: started, EnterpriseID: v.PFCPEnterpriseID,
			UsageReportingThreshold: v.UsageReportingThreshold, UsageLedger: ledger, Transport: pfcpCfg,
			OnUsage: r.onUsage(),
		})
		if err != nil {
			return fmt.Errorf("open PGW-U worker %s: %w", userIP, err)
		}
		w := &workerRuntime{client: client}
		w.plane = gateway.Worker{UserIP: userIP, Pool: pool, PrefixPool: prefixPool, Plane: client, Admit: w.admit}
		workers = append(workers, w)
		owners[userIP] = w
		planes = append(planes, w.plane)
	}
	leases := make(map[netip.Addr][]session.Session)
	for _, s := range recovered {
		w := owners[s.PGWUser.IP]
		if w == nil || s.APN != profiles[0].APN {
			return fmt.Errorf("durable session %d has inconsistent worker ownership", s.ID)
		}
		leases[s.PGWUser.IP] = append(leases[s.PGWUser.IP], s)
	}
	for _, w := range workers {
		if err := restorePDNLeases(w.plane.Pool, w.plane.PrefixPool, leases[w.plane.UserIP]); err != nil {
			return err
		}
	}
	allowed, err := config.Addrs(v.AllowedSGW, "allowed_sgw")
	if err != nil {
		return err
	}
	allowedEPDG, err := config.Addrs(v.AllowedEPDG, "allowed_epdg")
	if err != nil {
		return err
	}
	allowedTWAN, err := config.Addrs(v.AllowedTWAN, "allowed_twan")
	if err != nil {
		return err
	}
	transport := gtptransport.DefaultConfig()
	transport.DSCP = v.GTPCDSCP
	transport.PriorityDSCP = v.GTPCPriorityDSCP
	transport.RetransmitTimeout = r.retransmit
	transport.MaxRetransmits = v.MaxRetransmits
	control, err := gateway.New(gateway.Config{
		SendInitialEUTRANLocation: v.Gx != nil && v.Gx.SendInitialEUTRANLocation,
		HSSSubscribedAPNAMBR:      v.HSSSubscribedAPNAMBR, ReportBearerLoss: v.Gx != nil && v.Gx.ReportBearerLoss, MMEDedicatedBearerDelete: v.MMEDedicatedBearerDelete, PeerRecovery: r.peerJournal(), AllocateChargingID: r.allocateChargingID,
		S5Listen: netip.MustParseAddrPort(v.S5Listen), S5Advertise: netip.MustParseAddr(v.S5Advertise),
		PGWUUserIP: planes[0].UserIP, InterSGWEndMarkers: v.InterSGWEndMarkers, AllowedSGW: allowed, APNProfiles: profiles, Workers: planes, OrderedPeerRecovery: v.OrderedPeerRecovery, RecoveryCounter: counter,
		ReconcileWorkers: v.ReconcileWorkers, ProcedureTimeout: r.procedureTimeout, EchoInterval: r.echoInterval, PathFailureReleaseAfter: r.pathRelease, ChangeNotification: v.Gx != nil && v.Gx.ReportLocation, SuspendNotification: v.SuspendNotification, TraceDirectory: v.TraceDirectory, FQCSID: v.FQCSID, BearerResourceCommand: v.BearerResourceCommand, PCSCFRestoration: v.PCSCFRestoration, SubscriberSalt: []byte(v.SubscriberSalt),
		AccessAuthorizer: r.accessPeer(), S6bThreeGPPAccess: v.S6b != nil && v.S6b.RegisterLTE, PolicyPeer: r.policyPeer(), Credit: r.credit(), ChargingObservers: r.chargingObservers(), Transport: transport, AllowedEPDG: allowedEPDG, AllowedTWAN: allowedTWAN, OnEvent: func(e gateway.Event) {
			logger.Log(parent, eventLevel(e.Severity), e.Message, "procedure", e.Procedure, "peer", e.Peer)
		}}, store, nil, workers[0].client)
	if err != nil {
		return err
	}
	defer control.Close()
	if wal != nil {
		if err := wal.Start(); err != nil {
			return err
		}
	}
	if err := control.FinishPeerRecovery(); err != nil {
		return err
	}
	if r.s6bPeer != nil {
		stop := r.startS6b(parent, control)
		defer stop()
	}
	if r.gxPeer != nil {
		stop := r.startGx(parent, control, store)
		defer stop()
	}
	if r.gy != nil {
		stop := r.gy.start(parent, control)
		defer stop()
	}
	if r.accounting != nil {
		stop := r.accounting.start(parent, control)
		defer stop()
	}
	if r.records != nil {
		stop := r.records.start(parent, control)
		defer stop()
	}
	management := pgwapi.NewHandler(func() pgwapi.Snapshot {
		sessions := control.Sessions()
		counts := map[netip.Addr]int{}
		for _, s := range sessions {
			counts[s.PGWUser.IP]++
		}
		ready := 0
		metrics, rates := pgwcAPNSessionMetrics(v, sessions)
		restoration := pgwcRestoration(control.Counters(), control.TransportCounters(), counter, control.PathStates())
		restoration.SubscribedRatesByAPN = rates
		restoration.PDNsByAccess = pgwcAccessCounts(sessions)
		scope := map[string]string{"node": "pgw-c", "apn": pgwcMetricScope(v)}
		metrics = append(metrics, pgwcRestorationMetrics(restoration, scope)...)
		metrics = append(metrics, pgwcAccessMetrics(restoration, scope)...)
		for _, w := range workers {
			labels := map[string]string{"worker": w.plane.UserIP.String()}
			metrics = append(metrics, pgwcPathReportMetrics(w.client, labels)...)
			n := 0
			if w.ready.Load() {
				n = 1
				ready++
			}
			metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_worker_ready", Type: "gauge", Labels: labels, Value: float64(n)}, pgwapi.Metric{Name: "lodestar_pgw_worker_sessions", Type: "gauge", Labels: labels, Value: float64(counts[w.plane.UserIP])})
		}
		return r.withRecords(r.withAccounting(r.withCharging(r.withGxHealth(pgwapi.Snapshot{Restoration: &restoration, Component: "pgw-c", StartedAt: started, Healthy: ready > 0, Status: fmt.Sprintf("%d/%d workers ready", ready, len(workers)), Metrics: metrics}, pgwcMetricScope(v)), pgwcMetricScope(v)), pgwcMetricScope(v)), pgwcMetricScope(v))
	})
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	var servers []*http.Server
	errCh := make(chan error, len(workers)+3)
	start := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- fn()
		}()
	}
	defer func() {
		cancel()
		for _, s := range servers {
			_ = s.Close()
		}
		wg.Wait()
		// The transport invokes handlers asynchronously. Drain admitted operations
		// and close new admission before closing the durable local ledgers.
		for _, w := range workers {
			w.admission.Lock()
			w.ready.Store(false)
			w.admission.Unlock()
		}
	}()
	serveHTTP := func(addr string, handler http.Handler, tlsConfig *tls.Config, writeTimeout time.Duration) error {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		if tlsConfig != nil {
			l = tls.NewListener(l, tlsConfig)
		}
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 60 * time.Second}
		servers = append(servers, server)
		start(func() error { return server.Serve(l) })
		return nil
	}
	if err := serveHTTP(v.ManagementListen, management, nil, r.procedureTimeout+10*time.Second); err != nil {
		return err
	}
	if v.PolicyListen != "" {
		handler, err := policyapi.New(policyapi.Config{Token: r.policyToken, MaxBodyBytes: v.PolicyMaxBodyBytes, MaxInFlight: v.PolicyMaxInFlight, RequestTimeout: control.OperationTimeout()}, control)
		if err != nil {
			return err
		}
		if err := serveHTTP(v.PolicyListen, handler, r.policyTLS, control.OperationTimeout()+control.RollbackAllowance()+5*time.Second); err != nil {
			return err
		}
	}
	for _, w := range workers {
		start(func() error { return w.client.Serve(ctx) })
		wg.Add(1)
		go func() { defer wg.Done(); w.maintain(ctx, r, control, logger) }()
	}
	start(func() error { return control.Serve(ctx) })
	select {
	case <-parent.Done():
		return nil
	case err := <-errCh:
		return err
	}
}
