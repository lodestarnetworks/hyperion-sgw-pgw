package main

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"log/slog"
	"net/netip"
)

func logPathReport(logger *slog.Logger, worker netip.Addr) func(netip.Addr, bool) {
	return func(peer netip.Addr, recovered bool) {
		if recovered {
			logger.Info("PGW-U reported S5-U path recovery", "worker", worker, "sgw_u", peer)
		} else {
			logger.Warn("PGW-U reported S5-U path failure", "worker", worker, "sgw_u", peer)
		}
	}
}
func pgwcPathReportMetrics(client *pfcpclient.Client, labels map[string]string) []pgwapi.Metric {
	failed, recovered := client.PathReportCounts()
	return []pgwapi.Metric{
		{Name: "lodestar_pgwc_s5u_path_failure_reports_total", Help: "SGW-U peers reported failed by this associated PGW-U.", Type: "counter", Labels: labels, Value: float64(failed)},
		{Name: "lodestar_pgwc_s5u_path_recovery_reports_total", Help: "SGW-U peers reported recovered by this associated PGW-U.", Type: "counter", Labels: labels, Value: float64(recovered)},
	}
}
