package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/api"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/live"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "configs/single-host/sgw-c.yaml", "path to strict YAML configuration")
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	checkStateFlag := flag.Bool("check-state", false, "compare this configuration with the identity of its existing state and exit; reads only the state header, so it can run beside a running SGW-C")
	commandRollback := flag.Bool("check-mme-delete-rollback", false, "check stopped dedicated-bearer command journal before downgrade")
	subscribedRollback := flag.Bool("check-subscribed-rate-rollback", false, "check stopped subscribed-rate and bearer command journals before downgrade")
	restartRollback := flag.Bool("check-pgw-restart-rollback", false, "check stopped PGW Restart Notification state before downgrade")
	rewriteWAL := flag.Bool("rewrite-wal-v1", false, "rewrite a stopped SGW-C state file to batch-2-compatible snapshots and exit")
	userPlaneRollback := flag.Bool("check-user-plane-rollback", false, "check that a stopped SGW-C has no PDN connection on an SGW-U other than the one at pfcp_remote")
	showVersion := flag.Bool("version", false, "print version and exit")
	rollbackCfg := flag.String("ipv4-control-config", "", "validated prior IPv4-only configuration for a stopped control transport export")
	rollbackDir := flag.String("export-ipv4-control-state", "", "new absolute directory for a drained role and all epochs/sidecars")
	rateInputs := flag.String("release-a-default-rate-inputs", "", "provenance manifest for the exact stopped Release A SGW-C/PGW-C inputs")
	rateOutput := flag.String("export-release-a-default-rates", "", "new private SGW-C WAL containing proven bearer-specific rates")
	flag.Parse()
	if *checkStateFlag {
		valid := flag.NArg() == 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "check-state" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select only --config and --check-state")
			os.Exit(2)
		}
		value, err := config.LoadSGWC(*configPath)
		if err == nil {
			var report string
			if report, err = checkState(value); err == nil {
				fmt.Println(report)
				return
			}
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *rateInputs != "" || *rateOutput != "" {
		valid := *rateInputs != "" && *rateOutput != "" && flag.NArg() == 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "release-a-default-rate-inputs" && f.Name != "export-release-a-default-rates" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select --config, --release-a-default-rate-inputs and --export-release-a-default-rates")
			os.Exit(2)
		}
		cnt, err := exportLegacyRates(*configPath, *rateInputs, *rateOutput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "default rate export refused; unproven_pdns=%d: %v\n", cnt.Refused, err)
			os.Exit(1)
		}
		fmt.Printf("default rate export complete: corrected_pdns=%d unchanged_pdns=%d\n", cnt.Corrected, cnt.Unchanged)
		return
	}
	if *rollbackCfg != "" || *rollbackDir != "" {
		valid := *rollbackCfg != "" && *rollbackDir != "" && flag.NArg() == 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "ipv4-control-config" && f.Name != "export-ipv4-control-state" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select only --config, --ipv4-control-config and --export-ipv4-control-state")
			os.Exit(2)
		}
		if err := exportIPv4Control(*configPath, *rollbackCfg, *rollbackDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Exported drained IPv4 control-plane rollback directory with recovery and accounting state")
		return
	}
	if *commandRollback || *subscribedRollback {
		valid := flag.NArg() == 0 && *commandRollback != *subscribedRollback
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "check-mme-delete-rollback" && f.Name != "check-subscribed-rate-rollback" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select --config and exactly one stopped command rollback check")
			os.Exit(2)
		}
		err := checkCommandRollback(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("SGW-C command journals have no unresolved bearer or subscribed-rate procedures")
		return
	}
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *userPlaneRollback {
		valid := flag.NArg() == 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "check-user-plane-rollback" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select only --config and --check-user-plane-rollback")
			os.Exit(2)
		}
		counts, err := checkUserPlaneRollback(*configPath)
		for _, line := range counts {
			fmt.Println(line)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("every PDN connection is on the SGW-U at pfcp_remote")
		return
	}
	if *checkConfig {
		if _, err := config.LoadSGWC(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("SGW-C configuration is valid")
		return
	}
	if *restartRollback {
		if err := checkRestartRollback(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("PGW Restart Notification journal has no pending operations")
		return
	}
	if *rewriteWAL {
		if err := rewriteStoppedWAL(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *configPath, logger); err != nil {
		logger.Error("SGW-C stopped", "error", err)
		os.Exit(1)
	}
}

func prnIdentity(stateIdentity []byte) []byte {
	return append(append([]byte(nil), stateIdentity...), []byte("\x00sgwc-pgw-restart-intent-v1")...)
}

func checkCommandRollback(path string) error {
	v, err := config.LoadSGWC(path)
	if err != nil {
		return err
	}
	if err = controlstate.RequireRollbackOwner(v.StateFile); err != nil {
		return err
	}
	id, err := sgwcStateIdentity(v)
	if err != nil {
		return err
	}
	return session.WithStoppedControlWAL(v.StateFile, v.StateWALMaxBytes, id, func(_ *controlstate.Journal, _ int) error {
		return checkStoppedCommandSidecars(v, id)
	})
}

// Call with the primary SGW-C WAL exclusively held, before any conversion.
func checkStoppedCommandSidecars(v config.SGWC, id []byte) error {
	p := v.StateFile + ".g6"
	if v.MMEDedicatedBearerDelete {
		if _, err := os.Lstat(p); err != nil {
			return err
		}
	}
	if v.HSSSubscribedAPNAMBR {
		if _, err := os.Lstat(v.StateFile + ".g5"); err != nil {
			return err
		}
	}
	return errors.Join(gateway.CheckCommandRollback(p, id), gateway.CheckG5Rollback(v.StateFile+".g5", id))
}

func checkRestartRollback(path string) error {
	value, err := config.LoadSGWC(path)
	if err != nil {
		return err
	}
	if value.StateFile == "" {
		return errors.New("SGW-C durable state is disabled")
	}
	identity, err := sgwcStateIdentity(value)
	if err != nil {
		return err
	}
	return recoverystate.CheckNotificationRollback(value.StateFile+".prn", min(value.StateWALMaxBytes, 64<<20), prnIdentity(identity))
}

func rewriteStoppedWAL(path string) error {
	value, err := config.LoadSGWC(path)
	if err != nil {
		return err
	}
	if value.StateFile == "" {
		return errors.New("SGW-C durable state is disabled")
	}
	if _, err := os.Lstat(value.StateFile); err != nil {
		return err
	}
	identity, err := sgwcStateIdentity(value)
	if err != nil {
		return err
	}
	sessions, relocations, err := session.RewriteWALGuarded(value.StateFile, value.StateWALMaxBytes, identity, value.RecoveryCounter, value.MaxSessions, func() error { return checkStoppedCommandSidecars(value, identity) })
	if err != nil {
		return err
	}
	fmt.Printf("SGW-C format 1 journal verified: %d sessions, %d relocation records converted\n", sessions, relocations)
	return nil
}

func run(parent context.Context, path string, logger *slog.Logger) (resultErr error) {
	value, err := config.LoadSGWC(path)
	if err != nil {
		return err
	}
	arpEncoding, err := gtpv2.ParseARPEncoding(value.ARPPreemptionEncoding)
	if err != nil {
		return err
	}
	invertedMME, err := value.InvertedMMEARPPeers()
	if err != nil {
		return err
	}
	gtpv2.SetARPEncoding(arpEncoding)
	logger.Info("GTPv2 ARP pre-emption encoding", "encoding", arpEncoding.String())
	s11Listen, err := config.AddrPort(value.S11Listen, "s11Listen")
	if err != nil {
		return err
	}
	s11Advertise, err := config.Addr(value.S11Advertise, "s11Advertise")
	if err != nil {
		return err
	}
	allowedMME, err := config.Addrs(value.AllowedMME, "allowedMme")
	if err != nil {
		return err
	}
	s5Listen, err := config.AddrPort(value.S5Listen, "s5Listen")
	if err != nil {
		return err
	}
	s5Advertise, err := config.Addr(value.S5Advertise, "s5Advertise")
	if err != nil {
		return err
	}
	pgwControl, err := config.AddrPort(value.PGWControl, "pgwControl")
	if err != nil {
		return err
	}
	pgwPeers, err := value.PGWControlPeers()
	if err != nil {
		return err
	}
	pgwRoutes := make(map[string]netip.AddrPort, len(value.PGWRoutes))
	for index, route := range value.PGWRoutes {
		address, routeErr := config.AddrPort(route.Address, fmt.Sprintf("pgwRoutes[%d].address", index))
		if routeErr != nil {
			return routeErr
		}
		pgwRoutes[route.APN] = address
	}
	pfcpListen, err := config.AddrPort(value.PFCPListen, "pfcpListen")
	if err != nil {
		return err
	}
	pfcpAdvertise, err := config.Addr(value.PFCPAdvertise, "pfcpAdvertise")
	if err != nil {
		return err
	}
	pfcpRemote, err := config.AddrPort(value.PFCPRemote, "pfcpRemote")
	if err != nil {
		return err
	}
	accessIP, err := config.Addr(value.SGWUAccessIP, "sgwuAccessIp")
	if err != nil {
		return err
	}
	coreIP, err := config.Addr(value.SGWUCoreIP, "sgwuCoreIp")
	if err != nil {
		return err
	}
	procedureTimeout, err := config.Duration(value.ProcedureTimeout, "procedureTimeout")
	if err != nil {
		return err
	}
	echoInterval, err := config.EchoInterval(value.EchoInterval)
	if err != nil {
		return err
	}
	pathFailureRelease, err := config.PathFailureReleaseAfter(value.PathFailureReleaseAfter, value.EchoInterval)
	if err != nil {
		return err
	}
	restoredAfter, err := config.RestoredStateAfter(value.RestoredStateAfter, value.StateFile)
	if err != nil {
		return err
	}
	heartbeatInterval, err := config.Duration(value.HeartbeatInterval, "heartbeatInterval")
	if err != nil {
		return err
	}
	retransmit, err := config.Duration(value.RetransmitTimeout, "retransmitTimeout")
	if err != nil {
		return err
	}
	downlinkNotificationDelay, err := config.NonNegativeDuration(value.DownlinkNotificationDelay, "downlinkNotificationDelay")
	if err != nil {
		return err
	}
	stateIdentity, err := sgwcStateIdentity(value)
	if err != nil {
		return err
	}

	var stateWAL *session.WAL
	var peerRecoveryState *recoverystate.Store
	var restartIntents *recoverystate.Notifications
	var recovered []session.Session
	var peerRecovery map[string]uint8
	var commitPeerRecovery func(string, uint8) error
	var commitRestartIntent func(recoverystate.Notification) error
	var savedRestartIntents []recoverystate.Notification
	recoveryCounter := value.RecoveryCounter
	if value.StateFile != "" {
		// an old copy of the state (a restored backup) must not
		// be replayed as if it were current.
		recoveryStep, stateAge, movedState, err := controlstate.GuardRestoredState(value.StateFile, restoredAfter, time.Now())
		if err != nil {
			return err
		}
		if recoveryStep != 1 {
			logger.Warn("SGW-C durable state is older than restored_state_after; starting fresh and advancing the restart counter", "heartbeat_age", stateAge.Round(time.Second).String(), "moved_to", movedState)
		}
		stateWAL, recovered, err = session.OpenWAL(value.StateFile, value.StateWALMaxBytes, stateIdentity, value.RecoveryCounter)
		if err != nil {
			return explainStateIdentity(err)
		}
		defer func() { resultErr = errors.Join(resultErr, stateWAL.Close()) }()
		// Peers delete shared contexts when the advertised counter changes, so it
		// only changes when this boot carries no state over (TS 23.007).
		recoveryCounter, err = controlstate.ResolveAdvertisedRecoveryStep(value.StateFile+".recovery", stateWAL.FreshStart(), stateWAL.RecoveryCounter(), recoveryStep)
		if err != nil {
			return err
		}
		if restoredAfter > 0 {
			if err := controlstate.WriteHeartbeat(value.StateFile, time.Now()); err != nil {
				return err
			}
			stopHeartbeat := controlstate.KeepHeartbeat(parent, value.StateFile, controlstate.HeartbeatInterval(restoredAfter), func(err error) {
				logger.Warn("SGW-C state heartbeat not recorded", "error", err)
			})
			defer stopHeartbeat()
		}
		logger.Info("SGW-C durable state opened", "recovered_sessions", len(recovered), "recovery_counter", recoveryCounter)
		peerRecoveryMaxBytes := value.StateWALMaxBytes
		if peerRecoveryMaxBytes > 64<<20 {
			peerRecoveryMaxBytes = 64 << 20
		}
		peerIdentity := sgwPeerIdentity(stateIdentity)
		peerRecoveryState, err = recoverystate.Open(value.StateFile+".peers", peerRecoveryMaxBytes, peerIdentity)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, peerRecoveryState.Close()) }()
		peerRecovery = peerRecoveryState.Snapshot()
		commitPeerRecovery = peerRecoveryState.Commit
		_, intentErr := os.Stat(value.StateFile + ".prn")
		if intentErr != nil && !errors.Is(intentErr, os.ErrNotExist) {
			return intentErr
		}
		if value.PGWRestartNotification || intentErr == nil {
			identity := prnIdentity(stateIdentity)
			restartIntents, err = recoverystate.OpenNotifications(value.StateFile+".prn", peerRecoveryMaxBytes, identity)
			if err != nil {
				return err
			}
			defer func() { resultErr = errors.Join(resultErr, restartIntents.Close()) }()
			savedRestartIntents, commitRestartIntent = restartIntents.Snapshot(), restartIntents.Commit
		}
		logger.Info("SGW-C durable peer-recovery state opened", "peers", len(peerRecovery))
	} else {
		recoveryCounter = controlstate.EphemeralRecovery(value.RecoveryCounter, time.Now().Unix())
		logger.Warn("SGW-C durable state is disabled; sessions will not survive a control-plane restart", "recovery_counter", recoveryCounter)
	}
	vault, err := openIdentityVault(value, stateIdentity)
	if err != nil {
		return err
	}
	if vault != nil {
		defer func() { resultErr = errors.Join(resultErr, vault.Close()) }()
	}
	records, err := openSGWRecords(value, stateIdentity, vault, recovered)
	if err != nil {
		return err
	}
	if records != nil {
		defer func() { resultErr = errors.Join(resultErr, records.recorder.Close()) }()
	}
	var persister session.Persister
	if stateWAL != nil {
		persister = stateWAL
	}
	if records != nil {
		// TS 32.251 clause 5.1.2.2.2: every PDN removal closes its SGW-CDR.
		persister = recordingPersister{next: persister, records: records}
	}
	sessionStore := session.NewStoreWithPersister(value.MaxSessions, persister)
	if err := sessionStore.Restore(recovered); err != nil {
		return fmt.Errorf("restore SGW-C sessions: %w", err)
	}
	recoveredCount := len(recovered)
	if stateWAL != nil {
		if err := stateWAL.Start(); err != nil {
			return err
		}
		if err := restartIntents.Start(); err != nil {
			return err
		}
		if err := peerRecoveryState.Start(); err != nil {
			return err
		}
		logger.Info("SGW-C recovered state validated and ownership epoch committed", "sessions", recoveredCount, "recovery_counter", recoveryCounter)
	}
	recovered = nil

	started := pfcpassociation.RecoveryTimeStamp(time.Now())
	if err := pfcpassociation.WaitForRecoveryTimeStamp(parent, started); err != nil {
		return err
	}
	pfcpConfig := pfcptransport.DefaultConfig()
	pfcpConfig.DSCP = value.PFCPDSCP
	pfcpConfig.RetransmitTimeout = retransmit
	pfcpConfig.MaxRetransmits = value.MaxRetransmits
	usageLedger := usagereport.LedgerConfig{
		Identity: append(append([]byte(nil), stateIdentity...), []byte("\x00sgwc-pfcp-usage-v1")...),
		MaxBytes: value.StateWALMaxBytes,
	}
	if value.StateFile != "" {
		usageLedger.Path = value.StateFile + ".usage"
	}
	events := live.NewEventLog(200)
	var onUsage func(uint64, []usagereport.Report)
	var chargingObservers []gateway.ChargingObserver
	var cdrStats func() *telemetry.ChargingRecords
	if records != nil {
		onUsage, chargingObservers, cdrStats = records.usage, []gateway.ChargingObserver{records}, records.cdrStats
	}
	clientConfig := func(remote netip.AddrPort, ledger usagereport.LedgerConfig) pfcpclient.Config {
		return pfcpclient.Config{
			OnUsage: onUsage,
			OnPathReport: func(peer netip.Addr, recovered bool) {
				severity, summary := telemetry.SeverityWarning, "SGW-U reported a GTP-U path failure"
				if recovered {
					severity, summary = telemetry.SeverityInfo, "SGW-U reported a GTP-U path recovery"
				}
				events.Add("sgw-c", severity, "gtpu-path", summary, map[string]string{"peer": peer.String()})
			},
			Listen: pfcpListen, Advertise: pfcpAdvertise, Remote: remote,
			StartedAt: started, EnterpriseID: value.PFCPEnterpriseID,
			DownlinkNotificationDelay: downlinkNotificationDelay,
			MMENotificationDelay:      value.MMENotificationDelay,
			QCIDSCP:                   value.QCIDSCP,
			UsageReportingThreshold:   value.UsageReportingThreshold, UsageLedger: ledger, Transport: pfcpConfig,
			LoadControl: value.PFCPLoadControl,
		}
	}
	// With several SGW-Us every association shares one PFCP socket (T7).
	var shared *pfcpclient.Shared
	var pfcpClient *pfcpclient.Client
	var extraPlanes []userPlaneClient
	if len(value.AdditionalUserPlanes) == 0 {
		pfcpClient, err = pfcpclient.New(clientConfig(pfcpRemote, usageLedger))
	} else {
		shared, extraPlanes, pfcpClient, err = openUserPlanes(value, pfcpListen, pfcpConfig, pfcpRemote, usageLedger, clientConfig)
	}
	if err != nil {
		return err
	}
	closePFCP := func() error {
		var err error
		for _, plane := range extraPlanes {
			err = errors.Join(err, plane.client.Close())
		}
		err = errors.Join(err, pfcpClient.Close())
		if shared != nil {
			err = errors.Join(err, shared.Close())
		}
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	errCh := make(chan error, 4)
	if shared != nil {
		go func() { errCh <- shared.Serve(ctx) }()
	} else {
		go func() { errCh <- pfcpClient.Serve(ctx) }()
	}
	associateCtx, associateCancel := context.WithTimeout(ctx, procedureTimeout)
	err = pfcpClient.Associate(associateCtx)
	associateCancel()
	if err != nil {
		_ = closePFCP()
		return fmt.Errorf("initial SGW-U association: %w", err)
	}

	events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-association", "SGW-U association established", map[string]string{"peer": pfcpRemote.String()})
	associateUserPlanes(ctx, extraPlanes, procedureTimeout, events, logger)
	gtpConfig := gtptransport.DefaultConfig()
	gtpConfig.DSCP = value.GTPCDSCP
	gtpConfig.PriorityDSCP = value.GTPCPriorityDSCP
	gtpConfig.RetransmitTimeout = retransmit
	gtpConfig.MaxRetransmits = value.MaxRetransmits
	commandPath, g5Path := "", ""
	if value.StateFile != "" {
		commandPath = value.StateFile + ".g6"
		g5Path = value.StateFile + ".g5"
	}
	control, err := gateway.New(gateway.Config{
		S11Listen: s11Listen, S11Advertise: s11Advertise,
		HSSSubscribedAPNAMBR: value.HSSSubscribedAPNAMBR, G5LedgerPath: g5Path,
		MMEDedicatedBearerDelete: value.MMEDedicatedBearerDelete, CommandLedgerPath: commandPath, CommandLedgerIdentity: stateIdentity,
		S5Listen: s5Listen, S5Advertise: s5Advertise, PGWControl: pgwControl, PGWRoutes: pgwRoutes, AllowedPGWControlPeers: pgwPeers, RequireExplicitPGWRoute: value.RequireExplicitPGWRoute, SGWRelocation: value.SGWRelocation, ModifyAccessBearers: value.ModifyAccessBearers, PGWRestartNotification: value.PGWRestartNotification, RestartIntents: savedRestartIntents, CommitRestartIntent: commitRestartIntent,
		SGWUAccessIP: accessIP, SGWUCoreIP: coreIP, AllowedMME: allowedMME, InvertedMMEARP: invertedMME,
		OrderedPeerRecovery: value.OrderedPeerRecovery, RecoveryCounter: recoveryCounter, ProcedureTimeout: procedureTimeout, ReconcileWorkers: value.ReconcileWorkers,
		EchoInterval:            echoInterval,
		PathFailureReleaseAfter: pathFailureRelease,
		IndirectForwarding:      value.IndirectForwarding,
		ChangeNotification:      value.ChangeNotification,
		SuspendNotification:     value.SuspendNotification,
		TraceDirectory:          value.TraceDirectory,
		FQCSID:                  value.FQCSID,
		BearerResourceCommand:   value.BearerResourceCommand,
		OverloadControl:         value.OverloadControl,
		MMENotificationDelay:    value.MMENotificationDelay,
		SubscriberSalt:          []byte(value.SubscriberSalt), Transport: gtpConfig,
		PeerRecovery: peerRecovery, CommitPeerRecovery: commitPeerRecovery, OnEvent: events.GatewaySink,
		ChargingObservers: chargingObservers,
		PrimaryUserPlane:  primarySelection(value), UserPlanes: gatewayUserPlanes(extraPlanes),
		UserPlaneFailoverAfter: userPlaneFailoverAfter(value), UserPlaneFailoverRate: value.UserPlaneFailoverRate,
	}, sessionStore, pfcpClient)
	if err != nil {
		_ = closePFCP()
		return err
	}
	pfcpClient.SetErrorIndicationHandler(control.HandleErrorIndication)
	for _, plane := range extraPlanes {
		plane.client.SetErrorIndicationHandler(control.HandleErrorIndication)
	}
	var reconciled int
	if shared == nil {
		reconciled, err = control.ReconcileAll(ctx)
	} else {
		reconciled, err = control.ReconcileUserPlane(ctx, primarySelection(value).Name)
	}
	if err != nil {
		_ = control.Close()
		_ = closePFCP()
		return fmt.Errorf("initial SGW-U reconciliation after %d sessions: %w", reconciled, err)
	}
	reconcileCtx, reconcileCancel := context.WithTimeout(ctx, procedureTimeout)
	err = pfcpClient.CompleteReconciliation(reconcileCtx)
	reconcileCancel()
	if err != nil {
		_ = control.Close()
		_ = closePFCP()
		return fmt.Errorf("complete initial SGW-U reconciliation: %w", err)
	}
	events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-reconciliation", "SGW-U authoritative state replay completed", map[string]string{"sessions": fmt.Sprint(reconciled)})
	reconcileUserPlanes(ctx, control, extraPlanes, procedureTimeout, events, logger)
	var heartbeatLoop *replay.Loop
	if shared == nil {
		heartbeatLoop, err = newHeartbeat(control, pfcpClient, "SGW-U", heartbeatInterval, procedureTimeout, events, logger)
	} else {
		primary, _ := control.UserPlaneSessions(primarySelection(value).Name)
		heartbeatLoop, err = newHeartbeat(primary, pfcpClient, "SGW-U "+primarySelection(value).Name, heartbeatInterval, procedureTimeout, events, logger)
	}
	if err != nil {
		_ = control.Close()
		_ = closePFCP()
		return err
	}
	extraLoops, err := userPlaneLoops(control, extraPlanes, heartbeatInterval, procedureTimeout, events, logger)
	if err != nil {
		_ = control.Close()
		_ = closePFCP()
		return err
	}
	var stateStats func() session.WALStats
	if stateWAL != nil {
		stateStats = stateWAL.Stats
	}
	provider := live.NewControlProvider(live.ControlConfig{
		Started: started, Recovery: recoveryCounter,
		MMEAddresses: value.AllowedMME, PGWAddress: value.PGWControl,
		SGWUAddress: value.PFCPRemote, SGWUMetricsURL: value.SGWUMetricsURL,
		DurableState: stateWAL != nil, RecoveredSessions: uint64(recoveredCount), StateStats: stateStats,
		CDRStats:         cdrStats,
		PrimaryUserPlane: primarySelection(value).Name, UserPlanes: liveUserPlanes(extraPlanes),
	}, control, pfcpClient, events)
	httpServer := &http.Server{
		Addr:              value.ManagementListen,
		Handler:           api.NewHandler(provider, api.Config{AllowedOrigins: value.AllowedOrigins}),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	go func() { errCh <- control.Serve(ctx) }()
	go func() {
		err := httpServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()
	var inventoryServer *http.Server
	if value.DrainInventoryListen != "" {
		inventoryServer = &http.Server{
			Addr: value.DrainInventoryListen, Handler: drainInventoryHandler(sessionStore, s11Listen, s11Advertise, allowedMME[0]),
			ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second,
		}
		go func() {
			err := inventoryServer.ListenAndServe()
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			errCh <- err
		}()
	}
	stopRecords := func() {}
	if records != nil {
		stopRecords = records.start(ctx, control)
	}
	go provider.Run(ctx, time.Second)
	go heartbeatLoop.Run(ctx)
	go downlinkReports(ctx, control, pfcpClient, logger)
	for i, plane := range extraPlanes {
		go extraLoops[i].Run(ctx)
		go downlinkReports(ctx, control, plane.client, logger)
	}
	logger.Info("SGW-C started", "s11", control.S11Addr(), "s5c", control.S5Addr(), "sxa", pfcpRemote, "management", value.ManagementListen, "recovered_sessions", recoveredCount, "recovery_counter", recoveryCounter)

	var runErr error
	select {
	case <-parent.Done():
	case runErr = <-errCh:
		if runErr != nil {
			cancel()
		}
	}
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	httpErr := httpServer.Shutdown(shutdownCtx)
	if inventoryServer != nil {
		httpErr = errors.Join(httpErr, inventoryServer.Shutdown(shutdownCtx))
	}
	closeErr := errors.Join(control.Close(), closePFCP())
	stopRecords()
	logger.Info("SGW-C shutdown complete")
	return errors.Join(runErr, httpErr, closeErr)
}

func sgwcStateIdentity(value config.SGWC) ([]byte, error) {
	allowedMME := append([]string(nil), value.AllowedMME...)
	sort.Strings(allowedMME)
	pgwRoutes := append([]config.SGWCPGWRoute(nil), value.PGWRoutes...)
	sort.Slice(pgwRoutes, func(i, j int) bool {
		if pgwRoutes[i].APN != pgwRoutes[j].APN {
			return pgwRoutes[i].APN < pgwRoutes[j].APN
		}
		return pgwRoutes[i].Address < pgwRoutes[j].Address
	})
	return json.Marshal(struct {
		Schema                  uint8                 `json:"schema"`
		Component               string                `json:"component"`
		S11Listen               string                `json:"s11_listen"`
		S11Advertise            string                `json:"s11_advertise"`
		AllowedMME              []string              `json:"allowed_mme"`
		S5Listen                string                `json:"s5_listen"`
		S5Advertise             string                `json:"s5_advertise"`
		PGWControl              string                `json:"pgw_control"`
		PGWRoutes               []config.SGWCPGWRoute `json:"pgw_routes,omitempty"`
		RequireExplicitPGWRoute bool                  `json:"require_explicit_pgw_route,omitempty"`
		PFCPListen              string                `json:"pfcp_listen"`
		PFCPAdvertise           string                `json:"pfcp_advertise"`
		PFCPRemote              string                `json:"pfcp_remote"`
		SGWUAccessIP            string                `json:"sgwu_access_ip"`
		SGWUCoreIP              string                `json:"sgwu_core_ip"`
		SubscriberSecret        string                `json:"subscriber_secret"`
	}{
		Schema: 1, Component: "sgw-c", S11Listen: value.S11Listen, S11Advertise: value.S11Advertise,
		AllowedMME: allowedMME, S5Listen: value.S5Listen, S5Advertise: value.S5Advertise,
		PGWControl: value.PGWControl, PGWRoutes: pgwRoutes, RequireExplicitPGWRoute: value.RequireExplicitPGWRoute, PFCPListen: value.PFCPListen, PFCPAdvertise: value.PFCPAdvertise,
		PFCPRemote: value.PFCPRemote, SGWUAccessIP: value.SGWUAccessIP, SGWUCoreIP: value.SGWUCoreIP,
		SubscriberSecret: value.SubscriberSalt,
	})
}

func downlinkReports(ctx context.Context, control *gateway.Gateway, client *pfcpclient.Client, logger *slog.Logger) {
	for {
		select {
		case report := <-client.Reports():
			if err := control.HandleDownlinkReport(ctx, report); err != nil && ctx.Err() == nil {
				logger.Warn("idle downlink report handling failed", "cp_seid", report.CPSEID, "pdr_id", report.PDRID, "error", err)
			}
		case <-ctx.Done():
			return
		}
	}
}

// newHeartbeat returns the SGW-U heartbeat loop. After a failed heartbeat or
// an SGW-U restart it sets the association up again and keeps the replay round
// pending until every session is back at the SGW-U. Sessions that failed to
// replay are retried with bounded backoff; a successful heartbeat does not
// end the round. Only then is the Association Update sent, which makes the
// SGW-U delete what was not replayed.
func newHeartbeat(sessions replay.Sessions, client *pfcpclient.Client, name string, interval, timeout time.Duration, events *live.EventLog, logger *slog.Logger) (*replay.Loop, error) {
	return replay.NewLoop(replay.Config{
		Peer: client, Sessions: sessions, Name: name,
		Interval: interval, Timeout: timeout,
		PeerRestarted: func(err error) bool { return errors.Is(err, pfcpclient.ErrPeerRestarted) },
		Logger:        logger,
		OnReport:      func(report replay.Report) { addReplayEvent(events, report) },
	})
}

func addReplayEvent(events *live.EventLog, report replay.Report) {
	progress := map[string]string{
		"reconciledSessions": fmt.Sprint(report.Replayed + report.Present),
		"pendingSessions":    fmt.Sprint(report.Progress.Pending),
	}
	if report.RetryIn > 0 {
		progress["retryIn"] = report.RetryIn.String()
	}
	switch report.Kind {
	case replay.AssociateFailed:
		events.Add("sgw-c", telemetry.SeverityError, "pfcp-association", "SGW-U reassociation failed", nil)
	case replay.Reassociated:
		events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-association", "SGW-U association re-established; replaying sessions", map[string]string{"restart": fmt.Sprint(report.Restart)})
	case replay.ReplayIncomplete:
		events.Add("sgw-c", telemetry.SeverityError, "pfcp-reconciliation", "SGW-U reconciliation incomplete; retrying", progress)
	case replay.CompletionFailed:
		events.Add("sgw-c", telemetry.SeverityError, "pfcp-reconciliation", "SGW-U reconciliation completion failed; retrying", progress)
	case replay.AssociationLost:
		events.Add("sgw-c", telemetry.SeverityError, "pfcp-association", "SGW-U association lost during reconciliation", progress)
	case replay.Reconciled:
		events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-reconciliation", "SGW-U sessions reconciled", map[string]string{
			"sessions": fmt.Sprint(report.Replayed + report.Present), "alreadyPresent": fmt.Sprint(report.Present),
		})
	}
}
