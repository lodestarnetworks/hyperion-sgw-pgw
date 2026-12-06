package main

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// pgwuUserPlane is the worker's NOC dashboard model, or nil when the worker
// has nothing to report beyond the SGi TUN statistics collected per request.
func pgwuUserPlane(value config.PGWU, pfcp pfcpserver.Counters, packet dataplane.Counters) *telemetry.PGWU {
	var userPlane *telemetry.PGWU
	if value.InterSGWEndMarkers || packet.SGIRouterSolicitations != 0 || packet.QuotaExhausted != 0 {
		userPlane = &telemetry.PGWU{
			EndMarkersSent: pfcp.EndMarkersSent, EndMarkerSendErrors: pfcp.EndMarkerSendErrors,
			SGIRouterSolicitations: packet.SGIRouterSolicitations, QuotaDrops: packet.QuotaExhausted,
		}
	}
	if value.FastPath.Mode == "tcx" || value.FastPath.Mode == "xdp" {
		if userPlane == nil {
			userPlane = &telemetry.PGWU{}
		}
		fast := packet.FastPath
		userPlane.FastPath = &telemetry.PGWUFastPath{
			Sessions:      fast.ActiveSessions,
			UplinkPackets: fast.UplinkPackets, UplinkBytes: fast.UplinkBytes,
			DownlinkPackets: fast.DownlinkPackets, DownlinkBytes: fast.DownlinkBytes,
			FallbackPackets: fast.FallbackPackets, RouteMisses: fast.RouteMisses,
			RateDrops: fast.RateDrops, RewriteErrors: fast.RewriteErrors,
			SyncFailures: fast.SyncFailures, MissingState: fast.MissingState,
			XDPEgressPasses: fast.XDPEgressPasses, XDPRedirectTargets: fast.XDPRedirectTargets,
			XDPRefreshFailures: fast.XDPRefreshFailures,
			DedicatedBearers:   fast.DedicatedBearers, DedicatedUplinkPackets: fast.DedicatedUplinkPackets,
			DedicatedDownlinkPackets: fast.DedicatedDownlinkPackets,
		}
	}
	if pfcp.UsageReportsImmediate != 0 || pfcp.UsageImmediateFailures != 0 {
		if userPlane == nil {
			userPlane = &telemetry.PGWU{}
		}
		userPlane.UsageReportsImmediate, userPlane.UsageImmediateFailures = pfcp.UsageReportsImmediate, pfcp.UsageImmediateFailures
	}
	return userPlane
}
