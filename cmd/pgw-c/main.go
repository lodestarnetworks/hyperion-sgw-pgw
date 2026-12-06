package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/s6b"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/peerstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/policyapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var version = "dev"

type runtimeConfig struct {
	s6bPeer            *s6b.Peer
	peerRecovery       *peerstate.Store
	allocateChargingID func() (uint32, error)
	gxPeer             *gx.Peer
	gy                 *onlineCharging
	accounting         *accounting
	accountingSecrets  [][]byte
	records            *chargingRecords
	vault              *identity.Vault
	value              config.PGWC
	procedureTimeout   time.Duration
	heartbeatInterval  time.Duration
	retransmit         time.Duration
	echoInterval       time.Duration
	pathRelease        time.Duration
	restoredAfter      time.Duration
	policyToken        []byte
	policyTLS          *tls.Config
}

func main() {
	configPath := flag.String("config", "configs/single-host/pgw-c.yaml", "path to strict YAML configuration")
	checkConfig := flag.Bool("check-config", false, "validate configuration and exit")
	checkStateFlag := flag.Bool("check-state", false, "compare this configuration with the identity of its existing state and exit; reads only the state header, so it can run beside a running PGW-C")
	checkPoolFleet := flag.Bool("check-pool-fleet", false, "validate pool ownership across all supplied PGW-C configurations and exit")
	checkWorkerMTU := flag.String("check-worker-mtu", "", "compare effective MTUs with this PGW-U configuration and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	provision := flag.Bool("init-charging-ids", false, "initialize this PGW charging high-water ledger during commissioning")
	export := flag.String("export-legacy-charging-wal", "", "export offline session history to a new path for the previous PGW-C")
	flag.StringVar(export, "export-legacy-pgwc-wal", "", "export offline charging and default rule history for the previous PGW-C")
	restartRollback := flag.Bool("check-s5-restart-rollback", false, "check stopped PGW-C journals for unfinished restart withdrawals")
	preWLAN := flag.String("export-pre-wlan-wal", "", "export the stopped PGW-C session journal for the pre-S2a/S2b reader")
	preMarker := flag.String("export-pre-marker-wal", "", "export stopped PGW-C state for the predecessor that supports charging and default gate rules")
	preRatePair := flag.String("export-pre-subscribed-rate-state", "", "export the stopped PGW-C and Gx journals together for the 2d07 predecessor")
	preRate := flag.String("export-pre-subscribed-rate-wal", "", "export stopped PGW-C history for the predecessor after subscribed rate commands settle")
	preCommand := flag.String("export-pre-command-wal", "", "export the stopped PGW-C journal for an IPv4 pre-command reader")
	preCommandV6 := flag.String("export-0917-command-wal", "", "export the stopped PGW-C journal for the IPv6-capable 0917b41 pre-command reader")
	rollbackCfg := flag.String("ipv4-control-config", "", "validated prior IPv4-only configuration for a stopped control transport export")
	rollbackDir := flag.String("export-ipv4-control-state", "", "new absolute directory for a drained role and all epochs/sidecars")
	flag.Parse()
	if *preWLAN != "" {
		valid := flag.NArg() == 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "export-pre-wlan-wal" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select only --config and --export-pre-wlan-wal")
			os.Exit(2)
		}
		n, err := exportPreWLAN(*configPath, *preWLAN)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Previous-reader PGW-C journal validated with %d retained sessions.\n", n)
		return
	}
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
		value, err := config.LoadPGWC(*configPath)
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
	if *preRate != "" || *preRatePair != "" {
		valid := flag.NArg() == 0 && (*preRate == "" || *preRatePair == "")
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "export-pre-subscribed-rate-wal" && f.Name != "export-pre-subscribed-rate-state" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select --config and exactly one subscribed-rate rollback export")
			os.Exit(2)
		}
		var err error
		if *preRatePair != "" {
			err = exportManagedRatePair(*configPath, *preRatePair)
		} else {
			err = exportPreSubscribedRate(*configPath, *preRate)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *checkPoolFleet {
		if flag.NFlag() != 1 || flag.NArg() == 0 {
			fmt.Fprintln(os.Stderr, "usage: pgw-c -check-pool-fleet pgw-a.yaml pgw-b.yaml ...")
			os.Exit(2)
		}
		if err := config.CheckPGWPoolFleet(flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Validated pool ownership across %d PGW-C configurations\n", flag.NArg())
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
	if *preCommand != "" || *preCommandV6 != "" {
		valid := flag.NArg() == 0 && (*preCommand == "" || *preCommandV6 == "")
		flag.Visit(func(f *flag.Flag) {
			if f.Name != "config" && f.Name != "export-pre-command-wal" && f.Name != "export-0917-command-wal" {
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(os.Stderr, "select only --config and one pre-command export")
			os.Exit(2)
		}
		if *preCommandV6 != "" {
			*preCommand = *preCommandV6
		}
	}
	if *preMarker != "" || *preCommand != "" {
		if (*preMarker != "" && *preCommand != "") || *export != "" || *provision || *restartRollback || *checkConfig || *checkWorkerMTU != "" {
			fmt.Fprintln(os.Stderr, "select one maintenance operation")
			os.Exit(2)
		}
		*export = *preMarker
		if *preCommand != "" {
			*export = *preCommand
		}
	}
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *restartRollback {
		if *provision || *export != "" || *checkWorkerMTU != "" || *checkConfig {
			fmt.Fprintln(os.Stderr, "select one maintenance operation")
			os.Exit(2)
		}
		cfg, err := config.LoadPGWC(*configPath)
		if err == nil {
			err = checkS5RestartRollback(cfg)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("PGW-C S5 restart marking and PDN withdrawals drained")
		return
	}
	if *checkWorkerMTU != "" {
		if *provision || *export != "" {
			fmt.Fprintln(os.Stderr, "MTU verification and charging maintenance are separate operations")
			os.Exit(2)
		}
		if err := checkWorkerMTUFiles(*configPath, *checkWorkerMTU); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("PGW-C and PGW-U effective MTUs are compatible")
		return
	}
	if *provision || *export != "" {
		err := chargingMaintenance(*configPath, *provision, *export, *preMarker != "", *preCommand != "", *preCommandV6 != "")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	runtime, err := parseConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *checkConfig {
		for _, notice := range config.LegacyGxDedicatedRuleNotices(configuredAPNProfiles(runtime.value)) {
			fmt.Println("notice:", notice)
		}
		fmt.Println("PGW-C configuration is valid")
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, runtime, logger); err != nil {
		logger.Error("PGW-C stopped", "error", err)
		os.Exit(1)
	}
}

func parseConfig(path string) (runtimeConfig, error) {
	value, err := config.LoadPGWC(path)
	if err != nil {
		return runtimeConfig{}, err
	}
	procedureTimeout, err := config.Duration(value.ProcedureTimeout, "procedure_timeout")
	if err != nil {
		return runtimeConfig{}, err
	}
	heartbeatInterval, err := config.Duration(value.HeartbeatInterval, "heartbeat_interval")
	if err != nil {
		return runtimeConfig{}, err
	}
	retransmit, err := config.Duration(value.RetransmitTimeout, "retransmit_timeout")
	if err != nil {
		return runtimeConfig{}, err
	}
	echoInterval, err := config.EchoInterval(value.EchoInterval)
	if err != nil {
		return runtimeConfig{}, err
	}
	pathRelease, err := config.PathFailureReleaseAfter(value.PathFailureReleaseAfter, value.EchoInterval)
	if err != nil {
		return runtimeConfig{}, err
	}
	restoredAfter, err := config.RestoredStateAfter(value.RestoredStateAfter, value.StateFile)
	if err != nil {
		return runtimeConfig{}, err
	}
	if _, err := config.AddrPort(value.ManagementListen, "management_listen"); err != nil {
		return runtimeConfig{}, err
	}
	var policyToken []byte
	var policyTLS *tls.Config
	if value.PolicyListen != "" {
		policyToken, err = policyapi.LoadTokenFile(value.PolicyAuthTokenFile)
		if err != nil {
			return runtimeConfig{}, err
		}
		policyTLS, err = policyapi.LoadMTLSConfig(value.PolicyTLSCertFile, value.PolicyTLSKeyFile, value.PolicyTLSClientCAFile)
		if err != nil {
			return runtimeConfig{}, err
		}
	}
	accountingSecrets, err := readAccountingSecrets(value)
	if err != nil {
		return runtimeConfig{}, err
	}
	return runtimeConfig{
		accountingSecrets: accountingSecrets, value: value, procedureTimeout: procedureTimeout, heartbeatInterval: heartbeatInterval, retransmit: retransmit,
		echoInterval: echoInterval, pathRelease: pathRelease, restoredAfter: restoredAfter,
		policyToken: policyToken, policyTLS: policyTLS,
	}, nil
}

func run(parent context.Context, runtime runtimeConfig, logger *slog.Logger) (resultErr error) {
	value := runtime.value
	arpEncoding, err := gtpv2.ParseARPEncoding(value.ARPPreemptionEncoding)
	if err != nil {
		return err
	}
	gtpv2.SetARPEncoding(arpEncoding)
	logger.Info("GTPv2 ARP pre-emption encoding", "encoding", arpEncoding.String())
	s5Listen, _ := config.AddrPort(value.S5Listen, "s5_listen")
	s5Advertise, _ := config.Addr(value.S5Advertise, "s5_advertise")
	allowedSGW, _ := config.Addrs(value.AllowedSGW, "allowed_sgw")
	allowedEPDG, _ := config.Addrs(value.AllowedEPDG, "allowed_epdg")
	allowedTWAN, _ := config.Addrs(value.AllowedTWAN, "allowed_twan")
	pfcpListen, _ := config.AddrPort(value.PFCPListen, "pfcp_listen")
	pfcpAdvertise, _ := config.Addr(value.PFCPAdvertise, "pfcp_advertise")
	pfcpRemote, _ := config.AddrPort(value.PFCPRemote, "pfcp_remote")
	pgwuUserIP, _ := config.Addr(value.PGWUUserIP, "pgwu_user_ip")
	pgwuQCI1UserIP := netip.Addr{}
	if value.PGWUQCI1UserIP != "" {
		pgwuQCI1UserIP, _ = config.Addr(value.PGWUQCI1UserIP, "pgwu_qci1_user_ip")
	}
	apnProfiles, err := buildAPNProfiles(value)
	if err != nil {
		return err
	}
	for _, notice := range config.LegacyGxDedicatedRuleNotices(configuredAPNProfiles(value)) {
		logger.Warn("PGW-C APN profile relies on a legacy default", "notice", notice)
	}
	stateIdentity, err := pgwcStateIdentity(value)
	if err != nil {
		return err
	}
	var stateWAL *session.WAL
	var recovered []session.Session
	recoveryCounter := value.RecoveryCounter
	if value.StateFile != "" {
		// an old copy of the state (a restored backup) must not
		// be replayed as if it were current.
		recoveryStep, stateAge, movedState, err := controlstate.GuardRestoredState(value.StateFile, runtime.restoredAfter, time.Now())
		if err != nil {
			return err
		}
		if recoveryStep != 1 {
			logger.Warn("PGW-C durable state is older than restored_state_after; starting fresh and advancing the restart counter", "heartbeat_age", stateAge.Round(time.Second).String(), "moved_to", movedState)
		}
		stateWAL, recovered, resultErr = session.OpenWAL(value.StateFile, value.StateWALMaxBytes, stateIdentity, value.RecoveryCounter)
		if resultErr != nil {
			return explainStateIdentity(resultErr)
		}
		defer func() { resultErr = errors.Join(resultErr, stateWAL.Close()) }()
		// Peers delete shared contexts when the advertised counter changes, so it
		// only changes when this boot carries no state over (TS 23.007).
		recoveryCounter, resultErr = controlstate.ResolveAdvertisedRecoveryStep(value.StateFile+".recovery", stateWAL.FreshStart(), stateWAL.RecoveryCounter(), recoveryStep)
		if resultErr != nil {
			return resultErr
		}
		if runtime.restoredAfter > 0 {
			if resultErr = controlstate.WriteHeartbeat(value.StateFile, time.Now()); resultErr != nil {
				return resultErr
			}
			stopHeartbeat := controlstate.KeepHeartbeat(parent, value.StateFile, controlstate.HeartbeatInterval(runtime.restoredAfter), func(err error) {
				logger.Warn("PGW-C state heartbeat not recorded", "error", err)
			})
			defer stopHeartbeat()
		}
		logger.Info("PGW-C durable state opened", "recovered_sessions", len(recovered), "recovery_counter", recoveryCounter)
	} else {
		recoveryCounter = controlstate.EphemeralRecovery(value.RecoveryCounter, time.Now().Unix())
		logger.Warn("PGW-C durable state is disabled; sessions and UE leases will not survive a control-plane restart", "recovery_counter", recoveryCounter)
	}
	if stateWAL != nil {
		identity := peerstate.Identity(stateIdentity)
		runtime.peerRecovery, err = peerstate.Open(value.StateFile+".s5-peers", min(value.StateWALMaxBytes, 64<<20), identity)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, runtime.peerRecovery.Close()) }()
		if err := runtime.peerRecovery.Start(); err != nil {
			return err
		}
	}
	var persister session.Persister
	if stateWAL != nil {
		persister = stateWAL
	}
	sessionStore := session.NewStoreWithPersister(value.MaxSessions, persister)
	if err := sessionStore.Restore(recovered); err != nil {
		return fmt.Errorf("restore PGW-C sessions: %w", err)
	}

	if err := runtime.openS6b(value, stateIdentity, recovered); err != nil {
		return err
	}
	if runtime.s6bPeer != nil {
		defer func() { resultErr = errors.Join(resultErr, runtime.s6bPeer.Close()) }()
	}
	if value.DurableChargingIDs {
		allocator, err := charging.Open(value.StateFile+".charging", stateIdentity, recovered)
		if err != nil {
			return fmt.Errorf("open charging ledger: %w", err)
		}
		defer func() { resultErr = errors.Join(resultErr, allocator.Close()) }()
		runtime.allocateChargingID = allocator.Allocate
	} else if session.HasAssignedChargingIDs(recovered) {
		return errors.New("live assigned charging IDs require durable_charging_ids")
	}
	if value.Gx != nil {
		runtime.gxPeer, err = gx.Open(*value.Gx, value.StateFile+".gx", value.StateWALMaxBytes, value.MaxSessions, stateIdentity, recovered)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, runtime.gxPeer.Close()) }()
	}
	if runtime.gy, err = openGy(value, stateIdentity, recovered); err != nil {
		return err
	}
	if runtime.gy != nil {
		defer func() { resultErr = errors.Join(resultErr, runtime.gy.client.Close()) }()
	}
	if runtime.vault, err = openIdentityVault(value, stateIdentity); err != nil {
		return err
	}
	if runtime.vault != nil {
		defer func() { resultErr = errors.Join(resultErr, runtime.vault.Close()) }()
	}
	if runtime.accounting, err = openAccounting(value, stateIdentity, runtime.vault, recovered, runtime.accountingSecrets); err != nil {
		return err
	}
	if runtime.accounting != nil {
		defer func() { resultErr = errors.Join(resultErr, runtime.accounting.close()) }()
	}
	if runtime.records, err = openChargingRecords(value, stateIdentity, runtime.vault, recovered); err != nil {
		return err
	}
	if runtime.records != nil {
		defer func() { resultErr = errors.Join(resultErr, runtime.records.recorder.Close()) }()
	}
	if len(value.Workers) != 0 {
		return runWorkers(parent, runtime, logger, sessionStore, recovered, stateWAL, stateIdentity, recoveryCounter, apnProfiles)
	}
	if err := restoreAPNLeases(apnProfiles, recovered); err != nil {
		return err
	}
	recoveredCount := len(recovered)
	if stateWAL != nil {
		if err := stateWAL.Start(); err != nil {
			return err
		}
		logger.Info("PGW-C recovered sessions and UE leases validated; ownership epoch committed", "sessions", recoveredCount, "recovery_counter", recoveryCounter)
	}
	recovered = nil
	started := pfcpassociation.RecoveryTimeStamp(time.Now())
	if err := pfcpassociation.WaitForRecoveryTimeStamp(parent, started); err != nil {
		return err
	}
	pfcpConfig := pfcptransport.DefaultConfig()
	pfcpConfig.DSCP = value.PFCPDSCP
	pfcpConfig.RetransmitTimeout = runtime.retransmit
	pfcpConfig.MaxRetransmits = value.MaxRetransmits
	usageLedger := usagereport.LedgerConfig{
		Identity: append(append([]byte(nil), stateIdentity...), []byte("\x00pgwc-pfcp-usage-v1")...),
		MaxBytes: value.StateWALMaxBytes,
	}
	if value.StateFile != "" {
		usageLedger.Path = value.StateFile + ".usage"
	}
	pfcpClient, err := pfcpclient.New(pfcpclient.Config{
		QCIDSCP: value.QCIDSCP,
		Listen:  pfcpListen, Advertise: pfcpAdvertise, Remote: pfcpRemote,
		StartedAt: started, EnterpriseID: value.PFCPEnterpriseID,
		UsageReportingThreshold: value.UsageReportingThreshold, UsageLedger: usageLedger, Transport: pfcpConfig,
		OnPathReport: logPathReport(logger, pgwuUserIP), OnUsage: runtime.onUsage(),
		OnErrorIndication: func(report pfcpclient.ErrorIndicationReport) {
			logger.Warn("PGW-U reported a GTP-U Error Indication from the SGW; the PDN connection is kept", "cp_seid", report.CPSEID, "remote_tunnels", len(report.Remote))
		},
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	errCh := make(chan error, 4)
	go func() { errCh <- pfcpClient.Serve(ctx) }()
	associateCtx, associateCancel := context.WithTimeout(ctx, runtime.procedureTimeout)
	err = pfcpClient.Associate(associateCtx)
	associateCancel()
	if err != nil {
		_ = pfcpClient.Close()
		return fmt.Errorf("initial PGW-U association: %w", err)
	}

	gtpConfig := gtptransport.DefaultConfig()
	gtpConfig.DSCP = value.GTPCDSCP
	gtpConfig.PriorityDSCP = value.GTPCPriorityDSCP
	gtpConfig.RetransmitTimeout = runtime.retransmit
	gtpConfig.MaxRetransmits = value.MaxRetransmits
	control, err := gateway.New(gateway.Config{
		SendInitialEUTRANLocation: value.Gx != nil && value.Gx.SendInitialEUTRANLocation,
		HSSSubscribedAPNAMBR:      value.HSSSubscribedAPNAMBR, ReportBearerLoss: value.Gx != nil && value.Gx.ReportBearerLoss, MMEDedicatedBearerDelete: value.MMEDedicatedBearerDelete, PeerRecovery: runtime.peerJournal(), AllocateChargingID: runtime.allocateChargingID,
		S5Listen: s5Listen, S5Advertise: s5Advertise, PGWUUserIP: pgwuUserIP, PGWUQCI1UserIP: pgwuQCI1UserIP,
		InterSGWEndMarkers: value.InterSGWEndMarkers, AllowedSGW: allowedSGW, APNProfiles: apnProfiles, OrderedPeerRecovery: value.OrderedPeerRecovery, RecoveryCounter: recoveryCounter,
		ReconcileWorkers: value.ReconcileWorkers,
		ProcedureTimeout: runtime.procedureTimeout, SubscriberSalt: []byte(value.SubscriberSalt),
		EchoInterval: runtime.echoInterval, PathFailureReleaseAfter: runtime.pathRelease,
		ChangeNotification: value.Gx != nil && value.Gx.ReportLocation, SuspendNotification: value.SuspendNotification, TraceDirectory: value.TraceDirectory, FQCSID: value.FQCSID, BearerResourceCommand: value.BearerResourceCommand, PCSCFRestoration: value.PCSCFRestoration,
		AccessAuthorizer: runtime.accessPeer(), S6bThreeGPPAccess: value.S6b != nil && value.S6b.RegisterLTE, PolicyPeer: runtime.policyPeer(), Credit: runtime.credit(), ChargingObservers: runtime.chargingObservers(), Transport: gtpConfig, AllowedEPDG: allowedEPDG, AllowedTWAN: allowedTWAN,
		OnEvent: func(event gateway.Event) {
			logger.Log(ctx, eventLevel(event.Severity), event.Message, "procedure", event.Procedure, "peer", event.Peer, "subscriber", event.Subscriber)
		},
	}, sessionStore, nil, pfcpClient)
	if err != nil {
		_ = pfcpClient.Close()
		return err
	}
	if err := control.FinishPeerRecovery(); err != nil {
		_ = control.Close()
		_ = pfcpClient.Close()
		return err
	}
	if runtime.s6bPeer != nil {
		stop := runtime.startS6b(ctx, control)
		defer stop()
	}
	if runtime.gxPeer != nil {
		stop := runtime.startGx(ctx, control, sessionStore)
		defer stop()
	}
	reconciled, err := control.ReconcileAssociation(ctx, netip.Addr{}, pfcpClient.CompleteReconciliation)
	if err != nil {
		_ = control.Close()
		_ = pfcpClient.Close()
		return fmt.Errorf("initial PGW-U reconciliation after %d sessions: %w", reconciled, err)
	}
	logger.Info("PGW-U authoritative state replay completed", "sessions", reconciled)
	if runtime.gy != nil {
		stop := runtime.gy.start(ctx, control)
		defer stop()
	}
	if runtime.accounting != nil {
		stop := runtime.accounting.start(ctx, control)
		defer stop()
	}
	if runtime.records != nil {
		stop := runtime.records.start(ctx, control)
		defer stop()
	}
	var policyHandler *policyapi.Handler
	if value.PolicyListen != "" {
		policyHandler, err = policyapi.New(policyapi.Config{
			Token: runtime.policyToken, MaxBodyBytes: value.PolicyMaxBodyBytes,
			MaxInFlight: value.PolicyMaxInFlight, RequestTimeout: control.OperationTimeout(),
			OnEvent: func(event policyapi.Event) {
				if event.Result == "rejected" {
					logger.Warn("PGW-C policy operation", "operation", event.Operation, "policy_id", event.PolicyID, "session_id", event.SessionID, "result", event.Result, "code", event.Code, "reason", event.Reason)
					return
				}
				logger.Info("PGW-C policy operation", "operation", event.Operation, "policy_id", event.PolicyID, "session_id", event.SessionID, "result", event.Result)
			},
		}, control)
		if err != nil {
			_ = control.Close()
			_ = pfcpClient.Close()
			return err
		}
	}
	for index := range runtime.policyToken {
		runtime.policyToken[index] = 0
	}
	var reconcileFailures atomic.Uint64
	heartbeatLoop, err := newHeartbeat(control, pfcpClient, runtime.heartbeatInterval, runtime.procedureTimeout, &reconcileFailures, logger)
	if err != nil {
		_ = control.Close()
		_ = pfcpClient.Close()
		return err
	}
	handler := pgwapi.NewHandler(func() pgwapi.Snapshot {
		association, associated := pfcpClient.Association()
		status := "PFCP association unavailable"
		peer := pfcpRemote.String()
		if associated {
			status = "associated"
			if association.NodeAddress.IsValid() {
				peer = association.NodeAddress.String()
			}
		}
		counters := control.Counters()
		transportCounters := control.TransportCounters()
		pfcpTransportCounters := pfcpClient.TransportCounters()
		sessions := control.Sessions()
		associationValue := float64(0)
		if associated {
			associationValue = 1
		}
		labels := map[string]string{"node": "pgw-c", "apn": pgwcMetricScope(value)}
		durableState := float64(0)
		stateStats := session.WALStats{}
		if stateWAL != nil {
			durableState = 1
			stateStats = stateWAL.Stats()
		}
		tailRecovered := float64(0)
		if stateStats.RecoveredTail {
			tailRecovered = 1
		}
		usageStats := pfcpClient.UsageLedgerStats()
		usageDurable := float64(0)
		if usageStats.Durable {
			usageDurable = 1
		}
		usageTailRecovered := float64(0)
		if usageStats.WALRecoveredTail {
			usageTailRecovered = 1
		}
		policyEnabled := float64(0)
		policyStats := policyapi.Stats{}
		if policyHandler != nil {
			policyEnabled = 1
			policyStats = policyHandler.Stats()
		}
		restoration := pgwcRestoration(counters, transportCounters, recoveryCounter, control.PathStates())
		metrics, rates := pgwcAPNSessionMetrics(value, sessions)
		restoration.SubscribedRatesByAPN = rates
		restoration.PDNsByAccess = pgwcAccessCounts(sessions)
		metrics = append(metrics, pgwcRestorationMetrics(restoration, labels)...)
		metrics = append(metrics, pgwcAccessMetrics(restoration, labels)...)
		metrics = append(metrics, pgwcPathReportMetrics(pfcpClient, labels)...)
		return runtime.withRecords(runtime.withAccounting(runtime.withCharging(runtime.withGxHealth(pgwapi.Snapshot{
			Restoration: &restoration,
			Component:   "pgw-c", Healthy: associated, Status: status, StartedAt: started,
			Metrics: append(metrics, []pgwapi.Metric{
				{Name: "pfcp_association_state", Help: "PFCP association state (1 associated, 0 unavailable).", Type: "gauge", Labels: map[string]string{"node": "pgw-c", "peer": peer}, Value: associationValue},
				{Name: "lodestar_pgw_create_session_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "accepted"}, Value: float64(counters.CreateAccepted)},
				{Name: "lodestar_pgw_create_session_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "rejected"}, Value: float64(counters.CreateRejected)},
				{Name: "lodestar_pgw_modify_bearer_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "accepted"}, Value: float64(counters.ModifyAccepted)},
				{Name: "lodestar_pgw_delete_session_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "accepted"}, Value: float64(counters.DeleteAccepted)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "create", "result": "accepted"}, Value: float64(counters.CreateBearerAccepted)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "create", "result": "rejected"}, Value: float64(counters.CreateBearerRejected)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "update", "result": "accepted"}, Value: float64(counters.UpdateBearerAccepted)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "update", "result": "rejected"}, Value: float64(counters.UpdateBearerRejected)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "delete", "result": "accepted"}, Value: float64(counters.DeleteBearerAccepted)},
				{Name: "lodestar_pgw_bearer_procedure_total", Help: "PGW-initiated dedicated bearer procedures.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "procedure": "delete", "result": "rejected"}, Value: float64(counters.DeleteBearerRejected)},
				{Name: "lodestar_pgw_gtpv2_malformed_total", Type: "counter", Labels: map[string]string{"node": "pgw-c"}, Value: float64(transportCounters.Malformed)},
				{Name: "lodestar_pgw_control_socket_drops_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "interface": "s5c"}, Value: float64(transportCounters.SocketDrops)},
				{Name: "lodestar_pgw_control_socket_drops_total", Type: "counter", Labels: map[string]string{"node": "pgw-c", "interface": "sxb"}, Value: float64(pfcpTransportCounters.SocketDrops)},
				{Name: "lodestar_pgw_reconciliation_failures_total", Type: "counter", Labels: map[string]string{"node": "pgw-c"}, Value: float64(reconcileFailures.Load())},
				{Name: "lodestar_pgw_control_state_durable", Help: "Durable PGW-C session ownership enabled (1 enabled, 0 volatile).", Type: "gauge", Labels: labels, Value: durableState},
				{Name: "lodestar_pgw_control_state_wal_bytes", Help: "PGW-C durable journal size in bytes.", Type: "gauge", Labels: labels, Value: float64(stateStats.Bytes)},
				{Name: "lodestar_pgw_control_state_wal_records_total", Help: "PGW-C durable session transitions appended or recovered.", Type: "counter", Labels: labels, Value: float64(stateStats.DataRecords)},
				{Name: "lodestar_pgw_control_state_starts_total", Help: "PGW-C starts recorded in the durable journal.", Type: "counter", Labels: labels, Value: float64(stateStats.Starts)},
				{Name: "lodestar_pgw_control_state_compactions_total", Help: "Atomic PGW-C durable journal compactions completed by this process.", Type: "counter", Labels: labels, Value: float64(stateStats.Compactions)},
				{Name: "lodestar_pgw_control_state_recovered_sessions", Help: "PGW-C sessions recovered at this process start.", Type: "gauge", Labels: labels, Value: float64(recoveredCount)},
				{Name: "lodestar_pgw_control_state_tail_recovered", Help: "A partial final PGW-C journal record was safely truncated at this start.", Type: "gauge", Labels: labels, Value: tailRecovered},
				{Name: "lodestar_pgw_pfcp_usage_reports_total", Help: "PFCP usage reports processed by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "accepted"}, Value: float64(usageStats.ReportsAccepted)},
				{Name: "lodestar_pgw_pfcp_usage_reports_total", Help: "PFCP usage reports processed by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "duplicate"}, Value: float64(usageStats.ReportsDuplicate)},
				{Name: "lodestar_pgw_pfcp_usage_reports_total", Help: "PFCP usage reports processed by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "sequence_gap"}, Value: float64(usageStats.SequenceGaps)},
				{Name: "lodestar_pgw_pfcp_usage_reports_total", Help: "PFCP usage reports processed by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "sequence_conflict"}, Value: float64(usageStats.SequenceConflicts)},
				{Name: "lodestar_pgw_pfcp_usage_bytes_total", Help: "PFCP-reported telemetry bytes durably accepted by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "direction": "uplink"}, Value: float64(usageStats.UplinkBytes)},
				{Name: "lodestar_pgw_pfcp_usage_bytes_total", Help: "PFCP-reported telemetry bytes durably accepted by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "direction": "downlink"}, Value: float64(usageStats.DownlinkBytes)},
				{Name: "lodestar_pgw_pfcp_usage_packets_total", Help: "PFCP-reported telemetry packets durably accepted by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "direction": "uplink"}, Value: float64(usageStats.UplinkPackets)},
				{Name: "lodestar_pgw_pfcp_usage_packets_total", Help: "PFCP-reported telemetry packets durably accepted by PGW-C.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "direction": "downlink"}, Value: float64(usageStats.DownlinkPackets)},
				{Name: "lodestar_pgw_pfcp_usage_checkpoints", Help: "Active duplicate-detection checkpoints in PGW-C.", Type: "gauge", Labels: labels, Value: float64(usageStats.ActiveCheckpoints)},
				{Name: "lodestar_pgw_pfcp_usage_ledger_durable", Help: "Durable PGW-C usage-report reconciliation enabled.", Type: "gauge", Labels: labels, Value: usageDurable},
				{Name: "lodestar_pgw_pfcp_usage_ledger_wal_bytes", Help: "Current PGW-C usage-ledger journal size.", Type: "gauge", Labels: labels, Value: float64(usageStats.WALBytes)},
				{Name: "lodestar_pgw_pfcp_usage_ledger_wal_records_total", Help: "Durable PGW-C usage-ledger records.", Type: "counter", Labels: labels, Value: float64(usageStats.WALRecords)},
				{Name: "lodestar_pgw_pfcp_usage_ledger_compactions_total", Help: "Atomic PGW-C usage-ledger compactions.", Type: "counter", Labels: labels, Value: float64(usageStats.WALCompactions)},
				{Name: "lodestar_pgw_pfcp_usage_ledger_tail_recovered", Help: "Whether a partial PGW-C usage-ledger tail was safely recovered.", Type: "gauge", Labels: labels, Value: usageTailRecovered},
				{Name: "lodestar_pgw_pfcp_usage_checkpoint_remove_failures_total", Help: "Usage checkpoint tombstones that could not be persisted.", Type: "counter", Labels: labels, Value: float64(pfcpClient.UsageLedgerRemoveFailures())},
				{Name: "lodestar_pgw_pfcp_error_indication_reports_total", Help: "PFCP Error Indication Reports from the PGW-U: the SGW answered S5-U downlink with a GTP-U Error Indication.", Type: "counter", Labels: labels, Value: float64(pfcpClient.ErrorIndicationReports())},
				{Name: "lodestar_pgw_policy_api_enabled", Help: "Protected dedicated-bearer policy API enabled.", Type: "gauge", Labels: labels, Value: policyEnabled},
				{Name: "lodestar_pgw_policy_api_requests_total", Help: "Authenticated and unauthenticated policy API requests.", Type: "counter", Labels: labels, Value: float64(policyStats.Requests)},
				{Name: "lodestar_pgw_policy_api_auth_failures_total", Help: "Policy API requests rejected before routing due to invalid credentials.", Type: "counter", Labels: labels, Value: float64(policyStats.AuthFailures)},
				{Name: "lodestar_pgw_policy_api_bad_requests_total", Help: "Authenticated policy API requests rejected by strict input validation.", Type: "counter", Labels: labels, Value: float64(policyStats.BadRequests)},
				{Name: "lodestar_pgw_policy_api_operations_total", Help: "Authoritative dedicated-bearer policy outcomes.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "created"}, Value: float64(policyStats.Created)},
				{Name: "lodestar_pgw_policy_api_operations_total", Help: "Authoritative dedicated-bearer policy outcomes.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "updated"}, Value: float64(policyStats.Updated)},
				{Name: "lodestar_pgw_policy_api_operations_total", Help: "Authoritative dedicated-bearer policy outcomes.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "unchanged"}, Value: float64(policyStats.Unchanged)},
				{Name: "lodestar_pgw_policy_api_operations_total", Help: "Authoritative dedicated-bearer policy outcomes.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "deleted"}, Value: float64(policyStats.Deleted)},
				{Name: "lodestar_pgw_policy_api_operations_total", Help: "Authoritative dedicated-bearer policy outcomes.", Type: "counter", Labels: map[string]string{"node": "pgw-c", "result": "failed"}, Value: float64(policyStats.Failed)},
				{Name: "lodestar_pgw_policy_api_saturated_total", Help: "Policy operations rejected because the bounded in-flight limit was full.", Type: "counter", Labels: labels, Value: float64(policyStats.Saturated)},
				{Name: "lodestar_pgw_policy_api_in_flight", Help: "Current LTE bearer policy procedures in progress.", Type: "gauge", Labels: labels, Value: float64(policyStats.InFlight)},
			}...),
		}, labels["apn"]), labels["apn"]), labels["apn"]), labels["apn"])
	})
	httpServer := &http.Server{
		Addr: value.ManagementListen, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	var policyServer *http.Server
	var policyListener net.Listener
	if policyHandler != nil {
		policyListener, err = net.Listen("tcp", value.PolicyListen)
		if err != nil {
			_ = control.Close()
			_ = pfcpClient.Close()
			return fmt.Errorf("listen on PGW-C policy endpoint: %w", err)
		}
		defer policyListener.Close()
		if runtime.policyTLS != nil {
			policyListener = tls.NewListener(policyListener, runtime.policyTLS)
		}
		policyServer = &http.Server{
			Addr: value.PolicyListen, Handler: policyHandler, TLSConfig: runtime.policyTLS,
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: control.OperationTimeout() + control.RollbackAllowance() + 5*time.Second, IdleTimeout: 60 * time.Second,
		}
	}
	go func() { errCh <- control.Serve(ctx) }()
	go func() {
		err := httpServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()
	if policyServer != nil {
		go func() {
			err := policyServer.Serve(policyListener)
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			errCh <- err
		}()
	}
	go heartbeatLoop.Run(ctx)
	logger.Info("PGW-C started", "s5c", control.S5Addr(), "sxb", pfcpRemote, "apn_scope", pgwcMetricScope(value), "management", value.ManagementListen, "recovered_sessions", recoveredCount, "recovery_counter", recoveryCounter)
	if policyServer != nil {
		transport := "http"
		if runtime.policyTLS != nil {
			transport = "https-mtls"
		}
		logger.Info("PGW-C policy API started", "listen", value.PolicyListen, "transport", transport, "max_in_flight", value.PolicyMaxInFlight)
	}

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
	var policyErr error
	if policyServer != nil {
		policyErr = policyServer.Shutdown(shutdownCtx)
	}
	closeErr := errors.Join(control.Close(), pfcpClient.Close())
	logger.Info("PGW-C shutdown complete")
	return errors.Join(runErr, httpErr, policyErr, closeErr)
}

// configuredAPNProfiles returns the APN profiles, or the single legacy
// top-level APN as one profile.
func configuredAPNProfiles(value config.PGWC) []config.PGWCAPNProfile {
	configured := append([]config.PGWCAPNProfile(nil), value.APNProfiles...)
	if len(configured) == 0 {
		configured = []config.PGWCAPNProfile{{
			InterSGWEndMarkers: value.InterSGWEndMarkers, APN: value.APN, GxDedicatedRules: value.GxDedicatedRules, UEPoolPrefix: value.UEPoolPrefix, UEIPv6PoolPrefix: value.UEIPv6PoolPrefix, DNSIPv6: value.DNSIPv6, PCSCFIPv6: value.PCSCFIPv6, UEGateway: value.UEGateway,
			DNSIPv4: append([]string(nil), value.DNSIPv4...), PCSCFIPv4: append([]string(nil), value.PCSCFIPv4...),
			IPv4LinkMTU: value.IPv4LinkMTU, APNAMBRUplinkBPS: value.APNAMBRUplinkBPS,
			APNAMBRDownlinkBPS: value.APNAMBRDownlinkBPS,
		}}
	}
	return configured
}

func buildAPNProfiles(value config.PGWC) ([]gateway.APNProfile, error) {
	configured := configuredAPNProfiles(value)
	profiles := make([]gateway.APNProfile, 0, len(configured))
	for index, profile := range configured {
		pool, prefixPool, err := newPDNPools(profile.UEPoolPrefix, profile.UEGateway, profile.UEIPv6PoolPrefix, value.MaxSessions)
		if err != nil {
			return nil, fmt.Errorf("build address pools for APN %q: %w", profile.APN, err)
		}
		dns6, err := config.Addrs(profile.DNSIPv6, "dns_ipv6")
		if err != nil {
			return nil, err
		}
		pcscf6, err := config.Addrs(profile.PCSCFIPv6, "pcscf_ipv6")
		if err != nil {
			return nil, err
		}
		dns, err := config.Addrs(profile.DNSIPv4, fmt.Sprintf("apn_profiles[%d].dns_ipv4", index))
		if err != nil {
			return nil, err
		}
		pcscf, err := config.Addrs(profile.PCSCFIPv4, fmt.Sprintf("apn_profiles[%d].pcscf_ipv4", index))
		if err != nil {
			return nil, err
		}
		dedicatedRules, _ := profile.GxDedicatedRulesEnabled()
		profiles = append(profiles, gateway.APNProfile{
			InterSGWEndMarkers: profile.InterSGWEndMarkers, APN: profile.APN, GxDedicatedRules: &dedicatedRules, Pool: pool, PrefixPool: prefixPool, DNSIPv6: dns6, PCSCFIPv6: pcscf6, DNSIPv4: dns, PCSCFIPv4: pcscf,
			IPv4LinkMTU: profile.IPv4LinkMTU, APNAMBRUplinkBPS: profile.APNAMBRUplinkBPS,
			APNAMBRDownlinkBPS: profile.APNAMBRDownlinkBPS,
		})
	}
	return profiles, nil
}

func restoreAPNLeases(profiles []gateway.APNProfile, recovered []session.Session) error {
	owned := map[string][]session.Session{}
	for _, s := range recovered {
		apn := strings.ToLower(strings.TrimSpace(s.APN))
		owned[apn] = append(owned[apn], s)
	}
	for _, p := range profiles {
		apn := strings.ToLower(strings.TrimSpace(p.APN))
		if apn == "" || (p.Pool == nil && p.PrefixPool == nil) {
			return errors.New("restore PGW-C UE leases: invalid APN profile")
		}
		if err := restorePDNLeases(p.Pool, p.PrefixPool, owned[apn]); err != nil {
			return fmt.Errorf("restore PGW-C UE leases for APN %q: %w", apn, err)
		}
		delete(owned, apn)
	}
	if len(owned) > 0 {
		return errors.New("restore PGW-C UE leases: session APN outside configured profiles")
	}
	return nil
}

func pgwcStateIdentity(value config.PGWC) ([]byte, error) { return config.PGWCStateIdentity(value) }

// newHeartbeat returns the PGW-U heartbeat loop. After a failed heartbeat or a
// PGW-U restart it sets the association up again and keeps the replay round
// pending until every session is back at the PGW-U. Sessions that failed to
// replay are retried with bounded backoff; a successful heartbeat does not
// end the round. Only then is the Association Update sent, which makes the
// PGW-U delete what was not replayed. Each failed attempt counts in
// lodestar_pgw_reconciliation_failures_total.
func newHeartbeat(control *gateway.Gateway, client *pfcpclient.Client, interval, timeout time.Duration, reconcileFailures *atomic.Uint64, logger *slog.Logger) (*replay.Loop, error) {
	return replay.NewLoop(replay.Config{
		Peer: client, Sessions: control, Name: "PGW-U",
		Interval: interval, Timeout: timeout,
		PeerRestarted: func(err error) bool { return errors.Is(err, pfcpclient.ErrPeerRestarted) },
		Logger:        logger,
		OnReport: func(report replay.Report) {
			switch report.Kind {
			case replay.ReplayIncomplete, replay.CompletionFailed, replay.AssociationLost:
				reconcileFailures.Add(1)
			}
		},
	})
}

func eventLevel(severity string) slog.Level {
	switch severity {
	case "error":
		return slog.LevelError
	case "warning":
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

func (r runtimeConfig) peerJournal() gateway.PeerRecoveryJournal {
	if r.peerRecovery == nil {
		return nil
	}
	return r.peerRecovery
}

func checkS5RestartRollback(v config.PGWC) error {
	if v.StateFile == "" {
		return errors.New("a durable PGW-C state_file is required")
	}
	id, err := pgwcStateIdentity(v)
	if err != nil {
		return err
	}
	return session.WithRestartWithdrawalsDrained(v.StateFile, v.StateWALMaxBytes, id, v.RecoveryCounter, func() error {
		return peerstate.CheckDrained(v.StateFile+".s5-peers", min(v.StateWALMaxBytes, 64<<20), peerstate.Identity(id))
	})
}
