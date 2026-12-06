//go:build linux

package fastpath

import (
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

func TestBuildEntriesUsesOnlyEligibleForwardingRules(t *testing.T) {
	backend := &Backend{
		access: resolvedSide{neighbours: map[netip.Addr]endpoint{
			netip.MustParseAddr("10.1.0.2"): {ifindex: 1},
		}},
		core: resolvedSide{neighbours: map[netip.Addr]endpoint{
			netip.MustParseAddr("10.2.0.2"): {ifindex: 2},
		}},
	}
	accessOuter := rules.FTEID{TEID: 400, IP: netip.MustParseAddr("10.1.0.2")}
	coreOuter := rules.FTEID{TEID: 200, IP: netip.MustParseAddr("10.2.0.2")}
	session := rules.Session{
		CPSEID: 1, UPSEID: 2, Revision: 7,
		PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1},
			2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: netip.MustParseAddr("10.2.0.1")}, FARID: 2},
		},
		FARs: map[uint32]rules.FAR{
			1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &coreOuter},
			2: {ID: 2, ApplyAction: rules.ActionBuffer | rules.ActionNotifyControlPlane, DestinationInterface: rules.DestinationAccess, OuterHeader: &accessOuter},
		},
		QERs: map[uint32]rules.QER{}, URRs: map[uint32]rules.URR{},
	}
	entries, err := backend.buildEntries(session)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].tunnelKey.Source != sideAccess || entries[0].tunnelKey.Teid != 100 || entries[0].value.Teid != 200 {
		t.Fatalf("unexpected fast-path entries %#v", entries)
	}
}

// The kernel rule carries the portable path's PacketRule.AccessPeer, so an
// admitted eNB cannot use another eNB's uplink TEID on the TCX path either.
func TestBuildEntriesBindsUplinkToBearerAccessPeer(t *testing.T) {
	enb := netip.MustParseAddr("10.1.0.2")
	backend := &Backend{
		access: resolvedSide{neighbours: map[netip.Addr]endpoint{enb: {ifindex: 1}}},
		core:   resolvedSide{neighbours: map[netip.Addr]endpoint{netip.MustParseAddr("10.2.0.2"): {ifindex: 2}}},
	}
	accessOuter := rules.FTEID{TEID: 400, IP: enb}
	coreOuter := rules.FTEID{TEID: 200, IP: netip.MustParseAddr("10.2.0.2")}
	session := func(downAction rules.ApplyAction) rules.Session {
		return rules.Session{
			CPSEID: 1, UPSEID: 2, Revision: 3,
			PDRs: map[uint16]rules.PDR{
				1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1, URRIDs: []uint32{9}},
				2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: netip.MustParseAddr("10.2.0.1")}, FARID: 2, URRIDs: []uint32{9}},
			},
			FARs: map[uint32]rules.FAR{
				1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &coreOuter},
				2: {ID: 2, ApplyAction: downAction, DestinationInterface: rules.DestinationAccess, OuterHeader: &accessOuter},
			},
			QERs: map[uint32]rules.QER{}, URRs: map[uint32]rules.URR{9: {ID: 9}},
		}
	}
	uplink := func(entries []mapEntry) bpfRuleValue {
		t.Helper()
		for _, entry := range entries {
			if entry.tunnelKey.Source == sideAccess && entry.tunnelKey.Teid == 100 {
				return entry.value
			}
		}
		t.Fatalf("no uplink fast-path entry in %#v", entries)
		return bpfRuleValue{}
	}

	entries, err := backend.buildEntries(session(rules.ActionForward))
	if err != nil {
		t.Fatal(err)
	}
	if got := uplink(entries); got.Flags != 0 || got.AccessPeer != 0 {
		t.Fatalf("unbound backend set access binding %#v", got)
	}

	backend.bindAccessPeer = true
	entries, err = backend.buildEntries(session(rules.ActionForward))
	if err != nil {
		t.Fatal(err)
	}
	if got := uplink(entries); got.Flags != ruleFlagBindAccessPeer || got.AccessPeer != ipv4Native(enb) {
		t.Fatalf("uplink not bound to the bearer's eNB %#v", got)
	}
	for _, entry := range entries {
		if entry.tunnelKey.Source == sideCore && entry.value.Flags != 0 {
			t.Fatalf("downlink rule carries an access binding %#v", entry.value)
		}
	}

	// A buffering (idle) bearer shares its URR with the buffered downlink,
	// so the whole bearer stays on the portable path, which enforces the
	// binding itself: no kernel uplink rule exists to bypass it.
	entries, err = backend.buildEntries(session(rules.ActionBuffer | rules.ActionNotifyControlPlane))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.tunnelKey.Source == sideAccess {
			t.Fatalf("idle bearer kept a kernel uplink rule %#v", entry)
		}
	}

	// A bearer whose eNB cannot be resolved (here the directions do not share
	// one usage rule) admits nobody, matching the portable path's zero
	// AccessPeer: the kernel rule is bound to the zero address.
	unresolved := session(rules.ActionForward)
	down := unresolved.PDRs[2]
	down.URRIDs = []uint32{8}
	unresolved.PDRs[2] = down
	unresolved.URRs[8] = rules.URR{ID: 8}
	entries, err = backend.buildEntries(unresolved)
	if err != nil {
		t.Fatal(err)
	}
	if got := uplink(entries); got.Flags != ruleFlagBindAccessPeer || got.AccessPeer != 0 {
		t.Fatalf("unresolved bearer uplink admits an eNB %#v", got)
	}

	// S1 indirect forwarding (access to access) carries the source eNB's
	// packets and is never bound.
	forwarding := session(rules.ActionForward)
	forwarding.PDRs[3] = rules.PDR{ID: 3, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 500, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 3}
	forwarding.FARs[3] = rules.FAR{ID: 3, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &accessOuter}
	entries, err = backend.buildEntries(forwarding)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.tunnelKey.Teid == 500 && entry.value.Flags != 0 {
			t.Fatalf("indirect forwarding rule bound to an eNB %#v", entry.value)
		}
	}
}

// route_lookup needs no neighbour: any IPv4 peer gets an endpoint whose
// egress the program resolves per packet.
func TestRouteLookupEndpointsNeedNoNeighbour(t *testing.T) {
	backend := &Backend{
		access: resolvedSide{localIP: ipv4Native(netip.MustParseAddr("10.77.6.239")), routeLookup: true},
		core:   resolvedSide{localIP: ipv4Native(netip.MustParseAddr("10.213.243.2")), routeLookup: true},
	}
	got, err := backend.destination(rules.DestinationCore, netip.MustParseAddr("10.218.48.2"))
	if err != nil || got.localIP != backend.core.localIP || got.remoteIP != ipv4Native(netip.MustParseAddr("10.218.48.2")) || got.ifindex != 0 {
		t.Fatalf("core endpoint %#v %v", got, err)
	}
	got, err = backend.destination(rules.DestinationAccess, netip.MustParseAddr("10.100.100.5"))
	if err != nil || got.localIP != backend.access.localIP {
		t.Fatalf("access endpoint %#v %v", got, err)
	}
	if _, err := backend.destination(rules.DestinationAccess, netip.MustParseAddr("fd00::5")); err == nil {
		t.Fatal("IPv6 endpoint accepted by the IPv4 fast path")
	}
	backend.access.routeLookup = false
	if _, err := backend.destination(rules.DestinationAccess, netip.MustParseAddr("10.100.100.5")); err == nil {
		t.Fatal("neighbour mode accepted an unconfigured neighbour")
	}
}

func TestBuildEntriesAccountsURRAndFallsBackForUnsupportedPolicy(t *testing.T) {
	backend := &Backend{
		access: resolvedSide{neighbours: map[netip.Addr]endpoint{}},
		core: resolvedSide{neighbours: map[netip.Addr]endpoint{
			netip.MustParseAddr("10.2.0.2"): {ifindex: 2},
		}},
	}
	outer := rules.FTEID{TEID: 200, IP: netip.MustParseAddr("10.2.0.2")}
	base := rules.Session{
		CPSEID: 1, UPSEID: 2, Revision: 1,
		PDRs: map[uint16]rules.PDR{1: {
			ID: 1, SourceInterface: rules.SourceAccess,
			LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1, QERIDs: []uint32{1},
		}},
		FARs: map[uint32]rules.FAR{1: {
			ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outer,
		}},
		QERs: map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true}},
		URRs: map[uint32]rules.URR{},
	}
	if entries, err := backend.buildEntries(base); err != nil || len(entries) != 1 {
		t.Fatalf("plain rule entries=%d err=%v", len(entries), err)
	}
	// A QER maximum bit rate is policed in the kernel (TS 29.244 clause
	// 5.4.4) for up to two rated QERs; a third keeps the rule portable.
	backend.burst = 100 * time.Millisecond
	rateLimited := base
	rateLimited.QERs = map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, MaxUplinkBitsPerSecond: 1_000_000, MaxDownlinkBitsPerSecond: 7}}
	entries, err := backend.buildEntries(rateLimited)
	if err != nil || len(entries) != 1 {
		t.Fatalf("rate-limited rule entries=%d err=%v", len(entries), err)
	}
	if value := entries[0].value; value.QerIds != [2]uint32{1, 0} || value.Rates != [2]uint64{1_000_000, 0} ||
		value.BurstBits != [2]uint64{100_000, 0} || value.BurstNs != uint64(100*time.Millisecond) {
		t.Fatalf("rate-limited rule encodes %+v", value)
	}
	threeRated := base
	threeRated.PDRs = map[uint16]rules.PDR{1: {
		ID: 1, SourceInterface: rules.SourceAccess,
		LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1, QERIDs: []uint32{1, 2, 3},
	}}
	threeRated.QERs = map[uint32]rules.QER{}
	for id := uint32(1); id <= 3; id++ {
		threeRated.QERs[id] = rules.QER{ID: id, UplinkGateOpen: true, DownlinkGateOpen: true, MaxUplinkBitsPerSecond: 1_000_000}
	}
	if entries, err := backend.buildEntries(threeRated); err != nil || len(entries) != 0 {
		t.Fatalf("three rated QERs bypassed fallback: entries=%d err=%v", len(entries), err)
	}
	downlinkOnly := threeRated
	downlinkOnly.QERs = map[uint32]rules.QER{}
	for id := uint32(1); id <= 3; id++ {
		downlinkOnly.QERs[id] = rules.QER{ID: id, UplinkGateOpen: true, DownlinkGateOpen: true, MaxDownlinkBitsPerSecond: 1_000_000}
	}
	if entries, err := backend.buildEntries(downlinkOnly); err != nil || len(entries) != 1 || entries[0].value.QerIds != [2]uint32{} {
		t.Fatalf("rates of the other direction made the uplink rule portable or policed: entries=%d err=%v", len(entries), err)
	}
	voice := base
	voice.QERs = map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, QCI: 1, ARP: 2}}
	if entries, err := backend.buildEntries(voice); err != nil || len(entries) != 0 {
		t.Fatalf("QCI 1 rule bypassed fallback: entries=%d err=%v", len(entries), err)
	}
	backend.qci1EgressDSCP = 46
	if entries, err := backend.buildEntries(voice); err != nil || len(entries) != 0 {
		t.Fatalf("QCI 1 with no explicit FAR marking accelerated: %v, %v", entries, err)
	}
	far := base.FARs[1]
	far.TransportMark = 47 // EF, the configured traffic class
	voice.FARs = map[uint32]rules.FAR{1: far}
	if entries, err := backend.buildEntries(voice); err != nil || len(entries) != 1 || entries[0].value.TransportMark != 47 {
		t.Fatalf("QCI 1 with selected egress class: %v, %v", entries, err)
	}
	// A negotiated GBR voice bearer (with an MBR) is policed in the kernel.
	qer := voice.QERs[1]
	qer.MaxUplinkBitsPerSecond = 64_000
	voice.QERs[1] = qer
	if entries, err := backend.buildEntries(voice); err != nil || len(entries) != 1 || entries[0].value.QerIds[0] != 1 || entries[0].value.Rates[0] != 64_000 {
		t.Fatalf("voice bearer with an MBR: %v, %v", entries, err)
	}
	backend.qci1EgressDSCP = 0
	usage := base
	usage.PDRs = map[uint16]rules.PDR{1: {
		ID: 1, SourceInterface: rules.SourceAccess,
		LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1,
		QERIDs: []uint32{1}, URRIDs: []uint32{1},
	}}
	usage.URRs = map[uint32]rules.URR{1: {ID: 1, MeasureVolume: true}}
	if entries, err := backend.buildEntries(usage); err != nil || len(entries) != 1 || entries[0].value.UrrCount != 1 || entries[0].value.UrrIds[0] != 1 {
		t.Fatalf("URR rule was not kernel-accounted: entries=%#v err=%v", entries, err)
	}
	tooManyURRs := usage
	tooManyURRs.PDRs = map[uint16]rules.PDR{1: {
		ID: 1, SourceInterface: rules.SourceAccess,
		LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1,
		QERIDs: []uint32{1}, URRIDs: []uint32{1, 2, 3, 4, 5},
	}}
	tooManyURRs.URRs = map[uint32]rules.URR{
		1: {ID: 1, MeasureVolume: true}, 2: {ID: 2, MeasureVolume: true},
		3: {ID: 3, MeasureVolume: true}, 4: {ID: 4, MeasureVolume: true},
		5: {ID: 5, MeasureVolume: true},
	}
	if entries, err := backend.buildEntries(tooManyURRs); err != nil || len(entries) != 0 {
		t.Fatalf("rule with too many URRs bypassed fallback: entries=%d err=%v", len(entries), err)
	}
}

func TestBuildEntriesKeepsSharedURROnOneAccountingPath(t *testing.T) {
	backend := &Backend{
		core: resolvedSide{neighbours: map[netip.Addr]endpoint{
			netip.MustParseAddr("10.2.0.2"): {ifindex: 2},
		}},
	}
	outer := rules.FTEID{TEID: 200, IP: netip.MustParseAddr("10.2.0.2")}
	session := rules.Session{
		CPSEID: 1, UPSEID: 2, Revision: 1,
		PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 1, QERIDs: []uint32{1}, URRIDs: []uint32{1}},
			2: {ID: 2, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 101, IP: netip.MustParseAddr("10.1.0.1")}, FARID: 2, QERIDs: []uint32{2}, URRIDs: []uint32{1}},
		},
		FARs: map[uint32]rules.FAR{
			1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outer},
			2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outer},
		},
		QERs: map[uint32]rules.QER{
			1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true},
			2: {ID: 2, UplinkGateOpen: true, DownlinkGateOpen: true, QCI: 1, ARP: 1},
		},
		URRs: map[uint32]rules.URR{1: {ID: 1, MeasureVolume: true}},
	}
	entries, err := backend.buildEntries(session)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("shared URR split across kernel and portable paths: %#v", entries)
	}
}

func mustTestAddr(value string) netip.Addr { return netip.MustParseAddr(value) }
