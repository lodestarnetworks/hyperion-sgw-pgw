package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func TestUserPlaneTelemetryCarriesFastPathCounters(t *testing.T) {
	value := config.PGWU{FastPath: config.PGWUFastPath{Mode: "tcx", Interfaces: []string{"uepeer"}}}
	packet := dataplane.Counters{FastPath: dataplane.FastPathCounters{
		ActiveSessions: 3, UplinkPackets: 10, UplinkBytes: 1000, DownlinkPackets: 20, DownlinkBytes: 2000,
		FallbackPackets: 4, RouteMisses: 5, RateDrops: 6, RewriteErrors: 7, SyncFailures: 8, MissingState: 9, DedicatedBearers: 2, DedicatedUplinkPackets: 3, DedicatedDownlinkPackets: 4,
	}}
	got := pgwuUserPlane(value, pfcpserver.Counters{}, packet)
	want := telemetry.PGWUFastPath{Sessions: 3, UplinkPackets: 10, UplinkBytes: 1000, DownlinkPackets: 20, DownlinkBytes: 2000,
		FallbackPackets: 4, RouteMisses: 5, RateDrops: 6, RewriteErrors: 7, SyncFailures: 8, MissingState: 9, DedicatedBearers: 2, DedicatedUplinkPackets: 3, DedicatedDownlinkPackets: 4}
	if got == nil || got.FastPath == nil || *got.FastPath != want {
		t.Fatalf("dashboard model = %#v, want fast path %#v", got, want)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"fastPath":{`, `"routeMisses":5`, `"syncFailures":8`, `"missingState":9`, `"dedicatedUplinkPackets":3`, `"dedicatedDownlinkPackets":4`, `"dedicatedBearers":2`} {
		if !strings.Contains(string(encoded), field) {
			t.Fatalf("dashboard JSON %s lacks %s", encoded, field)
		}
	}
}

// XDP mode reports the same model plus its redirect counters.
func TestUserPlaneTelemetryCarriesXDPCounters(t *testing.T) {
	value := config.PGWU{FastPath: config.PGWUFastPath{Mode: "xdp", XDPAttach: "native", Interfaces: []string{"uepeer"}}}
	packet := dataplane.Counters{FastPath: dataplane.FastPathCounters{
		ActiveSessions: 2, UplinkPackets: 10, XDPEgressPasses: 4, XDPRedirectTargets: 1, XDPRefreshFailures: 3,
	}}
	got := pgwuUserPlane(value, pfcpserver.Counters{}, packet)
	if got == nil || got.FastPath == nil || got.FastPath.XDPEgressPasses != 4 || got.FastPath.XDPRedirectTargets != 1 ||
		got.FastPath.XDPRefreshFailures != 3 || got.FastPath.Sessions != 2 {
		t.Fatalf("dashboard model = %#v", got)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"xdpEgressPasses":4`, `"xdpRedirectTargets":1`, `"xdpRefreshFailures":3`} {
		if !strings.Contains(string(encoded), field) {
			t.Fatalf("dashboard JSON %s lacks %s", encoded, field)
		}
	}
}

func TestUserPlaneTelemetryOmitsFastPathWhenOff(t *testing.T) {
	if got := pgwuUserPlane(config.PGWU{}, pfcpserver.Counters{}, dataplane.Counters{}); got != nil {
		t.Fatalf("dashboard model without end markers, solicitations or fast path = %#v, want nil", got)
	}
	got := pgwuUserPlane(config.PGWU{InterSGWEndMarkers: true}, pfcpserver.Counters{EndMarkersSent: 2}, dataplane.Counters{})
	if got == nil || got.EndMarkersSent != 2 || got.FastPath != nil {
		t.Fatalf("dashboard model with end markers only = %#v", got)
	}
}
