package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/live"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// userPlaneClient is one additional SGW-U.
type userPlaneClient struct {
	config   config.SGWCUserPlane
	remote   netip.AddrPort
	access   netip.Addr
	core     netip.Addr
	client   *pfcpclient.Client
	sessions replay.Sessions
}

func primarySelection(value config.SGWC) gateway.UserPlaneSelection {
	selection := gateway.UserPlaneSelection{Name: "primary"}
	if p := value.PrimaryUserPlane; p != nil {
		selection = gateway.UserPlaneSelection{Name: p.Name, APNs: append([]string(nil), p.APNs...), TACs: p.TACs, ENBIDs: p.ENBIDs, Capacity: p.Capacity, Drain: p.Drain}
		if selection.Name == "" {
			selection.Name = "primary"
		}
	}
	return selection
}

// openUserPlanes opens the shared PFCP endpoint and one client per SGW-U.
// Each client keeps its own usage-report ledger, <state_file>.usage.<name>
// for the additional SGW-Us.
func openUserPlanes(value config.SGWC, listen netip.AddrPort, transport pfcptransport.Config, primaryRemote netip.AddrPort, primaryLedger usagereport.LedgerConfig, clientConfig func(netip.AddrPort, usagereport.LedgerConfig) pfcpclient.Config) (*pfcpclient.Shared, []userPlaneClient, *pfcpclient.Client, error) {
	shared, err := pfcpclient.Listen(listen, transport)
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error, clients []userPlaneClient, primary *pfcpclient.Client) (*pfcpclient.Shared, []userPlaneClient, *pfcpclient.Client, error) {
		for _, c := range clients {
			c.client.Close()
		}
		if primary != nil {
			primary.Close()
		}
		shared.Close()
		return nil, nil, nil, err
	}
	primary, err := pfcpclient.NewOnShared(clientConfig(primaryRemote, primaryLedger), shared)
	if err != nil {
		return fail(err, nil, nil)
	}
	var planes []userPlaneClient
	for _, plane := range value.AdditionalUserPlanes {
		remote, _ := netip.ParseAddrPort(plane.PFCPRemote)
		access, err := config.Addr(plane.AccessIP, "additional_user_planes.access_ip")
		if err != nil {
			return fail(err, planes, primary)
		}
		core, err := config.Addr(plane.CoreIP, "additional_user_planes.core_ip")
		if err != nil {
			return fail(err, planes, primary)
		}
		ledger := primaryLedger
		if ledger.Path != "" {
			ledger.Path += "." + plane.Name
		}
		client, err := pfcpclient.NewOnShared(clientConfig(remote, ledger), shared)
		if err != nil {
			return fail(fmt.Errorf("SGW-U %s: %w", plane.Name, err), planes, primary)
		}
		planes = append(planes, userPlaneClient{config: plane, remote: remote, access: access, core: core, client: client})
	}
	return shared, planes, primary, nil
}

// associateUserPlanes tries each additional SGW-U once at start. An SGW-U
// that does not answer takes no new PDN connections; its loop keeps trying.
func associateUserPlanes(ctx context.Context, planes []userPlaneClient, timeout time.Duration, events *live.EventLog, logger *slog.Logger) {
	for _, plane := range planes {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		err := plane.client.Associate(attempt)
		cancel()
		if err != nil {
			logger.Warn("SGW-U association failed; its reconciliation loop retries", "user_plane", plane.config.Name, "error", err)
			events.Add("sgw-c", telemetry.SeverityWarning, "pfcp-association", "SGW-U association failed at start", map[string]string{"userPlane": plane.config.Name})
			continue
		}
		events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-association", "SGW-U association established", map[string]string{"userPlane": plane.config.Name, "peer": plane.remote.String()})
	}
}

func gatewayUserPlanes(planes []userPlaneClient) []gateway.UserPlaneConfig {
	out := make([]gateway.UserPlaneConfig, 0, len(planes))
	for _, plane := range planes {
		p := plane.config
		out = append(out, gateway.UserPlaneConfig{
			UserPlaneSelection: gateway.UserPlaneSelection{Name: p.Name, APNs: append([]string(nil), p.APNs...), TACs: p.TACs, ENBIDs: p.ENBIDs, Capacity: p.Capacity, Drain: p.Drain},
			AccessIP:           plane.access, CoreIP: plane.core, Plane: plane.client,
		})
	}
	return out
}

func liveUserPlanes(planes []userPlaneClient) []live.UserPlaneSource {
	out := make([]live.UserPlaneSource, 0, len(planes))
	for _, plane := range planes {
		out = append(out, live.UserPlaneSource{Name: plane.config.Name, Address: plane.remote.String(), Client: plane.client})
	}
	return out
}

// userPlaneLoops starts one heartbeat and reconciliation loop per additional
// SGW-U. A loop associates, replays the PDN connections placed on its SGW-U
// and sends the Association Update, as the primary SGW-U's loop does.
func userPlaneLoops(control *gateway.Gateway, planes []userPlaneClient, interval, timeout time.Duration, events *live.EventLog, logger *slog.Logger) ([]*replay.Loop, error) {
	loops := make([]*replay.Loop, 0, len(planes))
	for _, plane := range planes {
		sessions, ok := control.UserPlaneSessions(plane.config.Name)
		if !ok {
			return nil, fmt.Errorf("SGW-U %s is not configured in the gateway", plane.config.Name)
		}
		loop, err := newHeartbeat(sessions, plane.client, "SGW-U "+plane.config.Name, interval, timeout, events, logger)
		if err != nil {
			return nil, err
		}
		loops = append(loops, loop)
	}
	return loops, nil
}

// reconcileUserPlanes replays, to each additional SGW-U associated at start,
// the PDN connections placed on it, then sends the Association Update. An
// SGW-U that fails is marked unavailable; its loop associates and replays
// again.
func reconcileUserPlanes(ctx context.Context, control *gateway.Gateway, planes []userPlaneClient, timeout time.Duration, events *live.EventLog, logger *slog.Logger) {
	for _, plane := range planes {
		if _, associated := plane.client.Association(); !associated {
			continue
		}
		replayed, err := control.ReconcileUserPlane(ctx, plane.config.Name)
		if err == nil {
			complete, cancel := context.WithTimeout(ctx, timeout)
			err = plane.client.CompleteReconciliation(complete)
			cancel()
		}
		if err != nil {
			plane.client.MarkUnavailable()
			logger.Warn("SGW-U reconciliation at start failed; its loop retries", "user_plane", plane.config.Name, "error", err)
			continue
		}
		events.Add("sgw-c", telemetry.SeverityInfo, "pfcp-reconciliation", "SGW-U authoritative state replay completed", map[string]string{"userPlane": plane.config.Name, "sessions": fmt.Sprint(replayed)})
	}
}

// checkUserPlaneRollback reads a stopped SGW-C's journal and counts its PDN
// connections per SGW-U, by the S1-U address of each default bearer. A
// release without T7, or a configuration without an SGW-U, sends every PDN
// to the SGW-U at pfcp_remote, so any PDN elsewhere blocks the change.
func checkUserPlaneRollback(path string) ([]string, error) {
	v, err := config.LoadSGWC(path)
	if err != nil {
		return nil, err
	}
	if v.StateFile == "" {
		return nil, errors.New("no state_file: nothing durable to check")
	}
	if err := controlstate.RequireRollbackOwner(v.StateFile); err != nil {
		return nil, err
	}
	return userPlaneRollbackCounts(v)
}

func userPlaneRollbackCounts(v config.SGWC) ([]string, error) {
	id, err := sgwcStateIdentity(v)
	if err != nil {
		return nil, err
	}
	names := map[netip.Addr]string{}
	primary := primarySelection(v).Name
	if access, err := netip.ParseAddr(v.SGWUAccessIP); err == nil {
		names[access.Unmap()] = primary
	}
	for _, plane := range v.AdditionalUserPlanes {
		if access, err := netip.ParseAddr(plane.AccessIP); err == nil {
			names[access.Unmap()] = plane.Name
		}
	}
	counts := map[string]int{primary: 0}
	elsewhere := 0
	err = session.WithStoppedSessions(v.StateFile, v.StateWALMaxBytes, id, func(live []session.Session) error {
		for _, s := range live {
			name := "unknown"
			for _, b := range s.Bearers {
				if b.Default {
					if n, ok := names[b.SGWUAccess.IP.Unmap()]; ok {
						name = n
					}
				}
			}
			counts[name]++
			if name != primary {
				elsewhere++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(counts))
	for name := range counts {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	lines := make([]string, 0, len(keys))
	for _, name := range keys {
		lines = append(lines, fmt.Sprintf("user_plane=%s pdn_connections=%d", name, counts[name]))
	}
	if elsewhere != 0 {
		return lines, fmt.Errorf("%d PDN connections are on SGW-Us other than %s; drain them first", elsewhere, primary)
	}
	return lines, nil
}

// userPlaneFailoverAfter is the validated user_plane_failover_after.
func userPlaneFailoverAfter(value config.SGWC) time.Duration {
	after, _ := time.ParseDuration(value.UserPlaneFailoverAfter)
	return after
}
