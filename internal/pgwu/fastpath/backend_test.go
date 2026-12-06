//go:build linux

package fastpath

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestEligibilityKeepsUnsupportedTunnelsPortable(t *testing.T) {
	backend := &Backend{localIP: testLocal}
	base := testSession()
	if !backend.eligible(base) {
		t.Fatal("single-bearer session is not eligible")
	}
	for name, mutate := range map[string]func(*rules.Session){
		"charging grant": func(s *rules.Session) {
			s.QuotaURRs = []rules.QuotaURR{{URRID: 11, Generation: 1, HasVolumeQuota: true, VolumeQuota: 1 << 40}}
		},
		"dedicated bearer": func(s *rules.Session) { s.DedicatedBearers = []rules.Bearer{{QCI: 1}} },
		"other S5-U":       func(s *rules.Session) { s.Local.IP = netip.MustParseAddr("10.199.3.4") },
		"IPv6 SGW-U":       func(s *rules.Session) { s.Remote.IP = netip.MustParseAddr("fd00::1") },
		"no SGW-U TEID":    func(s *rules.Session) { s.Remote.TEID = 0 },
		"no UE address":    func(s *rules.Session) { s.UEIPv4, s.UEIPv6Prefix = netip.Addr{}, netip.Prefix{} },
		"IPv6 /56 only": func(s *rules.Session) {
			s.UEIPv4, s.UEIPv6Prefix = netip.Addr{}, netip.MustParsePrefix("2001:db8:1::/56")
		},
	} {
		session := base
		mutate(&session)
		if backend.eligible(session) {
			t.Errorf("%s: eligible, want portable", name)
		}
	}
	v6Only := base
	v6Only.UEIPv4 = netip.Addr{}
	if !backend.eligible(v6Only) {
		t.Fatal("IPv6-only /64 session is not eligible")
	}
}

func TestEligibilityKeepsSessionsHoldingALocalAddressPortable(t *testing.T) {
	// The native pilot's IMS workers hold a readiness probe source on lo: the
	// UE gateway and the network address of the IPv6 pool, which falls in the
	// first /64 the PGW-C hands out.
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.218.68.1"),
		netip.MustParseAddr("fd42:16:6:1800::"), netip.MustParseAddr("fe80::2")}
	backend := &Backend{localIP: testLocal, localAddresses: func() ([]netip.Addr, error) { return local, nil }}
	session := testSession()
	session.UEIPv4, session.UEIPv6Prefix = netip.MustParseAddr("10.218.68.9"), netip.MustParsePrefix("fd42:16:6:1801::/64")
	if !backend.eligible(session) {
		t.Fatal("session clear of local addresses is not eligible")
	}
	for name, mutate := range map[string]func(*rules.Session){
		"IPv6 /64 holds the probe source": func(s *rules.Session) { s.UEIPv6Prefix = netip.MustParsePrefix("fd42:16:6:1800::/64") },
		"IPv4 is a local address":         func(s *rules.Session) { s.UEIPv4 = netip.MustParseAddr("10.218.68.1") },
		"IPv4-mapped local address":       func(s *rules.Session) { s.UEIPv4 = netip.MustParseAddr("::ffff:10.218.68.1") },
	} {
		mutated := session
		mutate(&mutated)
		if backend.eligible(mutated) {
			t.Errorf("%s: eligible, want portable", name)
		}
	}
	backend.localAddresses = func() ([]netip.Addr, error) { return nil, errors.New("netlink unavailable") }
	if backend.eligible(session) {
		t.Error("eligible although the namespace addresses are unknown")
	}
}

func TestSessionValueEncodesRatesFlagsAndAddresses(t *testing.T) {
	backend := &Backend{localIP: testLocal, burst: 100 * time.Millisecond, ecnDecap: true,
		ecnCopy: map[netip.Addr]struct{}{testSGW: {}}}
	session := testSession()
	session.MaxUplinkBitsPerSecond, session.MaxDownlinkBitsPerSecond = 2_000_000, 4_000_000
	session.APNAMBR = rules.AggregateRate{QERID: 2, UplinkBPS: 10_000_000, DownlinkBPS: 20_000_000}
	session.DownlinkMark = pfcp.TransportMark(10 + 1)
	value := backend.sessionValue(session)
	if value.UplinkRates != [2]uint64{2_000_000, 10_000_000} || value.DownlinkRates != [2]uint64{4_000_000, 20_000_000} {
		t.Fatalf("rates %#v %#v", value.UplinkRates, value.DownlinkRates)
	}
	if value.UplinkCapacities != [2]uint64{200_000, 1_000_000} || value.DownlinkCapacities != [2]uint64{400_000, 2_000_000} {
		t.Fatalf("capacities %#v %#v", value.UplinkCapacities, value.DownlinkCapacities)
	}
	want := flagHasIPv4 | flagHasIPv6 | flagUplinkGate | flagDownlinkGate | flagECNDecap | flagECNCopy
	if value.Flags != want || value.OuterTos != 10<<2 {
		t.Fatalf("flags %#x tos %#x", value.Flags, value.OuterTos)
	}
	prefix := testUE6.Addr().As16()
	if value.UeIpv4 != ipv4Native(testUE4) || value.SgwIp != ipv4Native(testSGW) || value.SgwTeid != 0x2000 ||
		value.LocalTeid != 0x1000 || value.UrrId != 9 ||
		value.UeIpv6Prefix != [2]uint32{binary.NativeEndian.Uint32(prefix[0:4]), binary.NativeEndian.Uint32(prefix[4:8])} {
		t.Fatalf("addresses %#v", value)
	}
	backend.ecnDecap, backend.ecnCopy = false, nil
	session.UplinkGateOpen = false
	if value := backend.sessionValue(session); value.Flags != flagHasIPv4|flagHasIPv6|flagDownlinkGate {
		t.Fatalf("flags without ECN and with a closed uplink gate %#x", value.Flags)
	}
	_ = gtpuecn.Profile{}
}

func TestRateForDurationMatchesPortablePolicy(t *testing.T) {
	for _, test := range []struct {
		rate     uint64
		duration time.Duration
		want     uint64
	}{
		{0, time.Second, 0},
		{8_000, 100 * time.Millisecond, 800},
		{10_000_000_000, 100 * time.Millisecond, 1_000_000_000},
		{3, 1500 * time.Millisecond, 4},
	} {
		if got := rateForDuration(test.rate, test.duration); got != test.want {
			t.Errorf("rateForDuration(%d, %v) = %d, want %d", test.rate, test.duration, got, test.want)
		}
	}
}

func TestEligibilityForDedicatedBearerFilters(t *testing.T) {
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, tftSession())
	backend := &Backend{localIP: testLocal, maxDedicated: maxDedicatedBearers(Config{})}
	if backend.eligible(session) {
		t.Fatal("legacy config offloaded a multi-bearer PDN")
	}
	backend.maxDedicated = maxDedicatedBearers(Config{DedicatedBearers: true})
	if !backend.eligible(session) {
		t.Fatal("multi-bearer PDN unexpectedly portable")
	}
	// Even an otherwise eligible TFT must visit portable quota enforcement
	// when its dedicated bearer shares a Gy quota (TS 29.244 clause 5.2.2.2).
	session.QuotaURRs = []rules.QuotaURR{{URRID: 81, Generation: 1, HasVolumeQuota: true, VolumeQuota: 4096}}
	session.DedicatedBearers[0].QuotaURRID = 81
	if backend.eligible(session) {
		t.Fatal("charged TFT bearer bypassed portable quota enforcement")
	}
	session.QuotaURRs = nil
	session.DedicatedBearers[0].QuotaURRID = 0
	backend.dedicatedTotal = backend.maxDedicated - 1
	if backend.eligible(session) {
		t.Fatal("dedicated map budget exceeded")
	}
	backend.dedicatedTotal = 0
	for _, check := range []struct {
		direction gtpv2.TFTDirection
		limit     int
	}{
		{gtpv2.TFTDirectionUplink, maxUplinkFilters}, {gtpv2.TFTDirectionDownlink, maxDownlinkFilters},
	} {
		bearer := session.DedicatedBearers[0]
		filter := bearer.Filters[0]
		filter.Filter.Direction = check.direction
		bearer.Filters = make([]rules.FlowFilter, check.limit)
		for i := range bearer.Filters {
			bearer.Filters[i] = filter
		}
		session.DedicatedBearers = []rules.Bearer{bearer}
		if !backend.eligible(session) {
			t.Fatalf("filters at %v bound should fit", check.direction)
		}
		session.DedicatedBearers[0].Filters = append(bearer.Filters, filter)
		if backend.eligible(session) {
			t.Fatalf("filters above %v bound accepted", check.direction)
		}
	}
}
