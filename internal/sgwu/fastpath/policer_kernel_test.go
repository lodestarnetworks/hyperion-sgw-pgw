//go:build linux

package fastpath

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// policedPacket is kernelTestPacket with a G-PDU payload of n bytes.
func policedPacket(t *testing.T, n int) []byte {
	t.Helper()
	template := kernelTestPacket(t, false)
	packet := make([]byte, 50+n)
	copy(packet, template[:50])
	binary.BigEndian.PutUint16(packet[16:18], uint16(len(packet)-14))
	binary.BigEndian.PutUint16(packet[38:40], uint16(len(packet)-34))
	binary.BigEndian.PutUint16(packet[44:46], uint16(n))
	packet[24], packet[25] = 0, 0
	binary.BigEndian.PutUint16(packet[24:26], internetChecksum(packet[14:34]))
	return packet
}

// policeTestRule gives the test rule (UP-SEID 10, access TEID 100) rated
// QERs and stages their buckets, as Backend does before activating a rule.
func policeTestRule(t *testing.T, objects *bpfObjects, qers map[uint32]uint64, burst time.Duration) {
	t.Helper()
	key := bpfRuleKey{UpSeid: 10, Revision: 1, Source: sideAccess, Teid: 100}
	var rule bpfRuleValue
	if err := objects.PacketRules.Lookup(&key, &rule); err != nil {
		t.Fatal(err)
	}
	rule.BurstNs = uint64(burst)
	index := 0
	for _, id := range []uint32{1, 2} {
		rate, ok := qers[id]
		if !ok {
			continue
		}
		rule.QerIds[index], rule.Rates[index], rule.BurstBits[index] = id, rate, rateForDuration(rate, burst)
		meter := bpfMeterKey{UpSeid: 10, QerId: id, Source: sideAccess}
		zero := bpfMeterValue{}
		if err := objects.RateStates.Update(&meter, &zero, ebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
		index++
	}
	if err := objects.PacketRules.Update(&key, &rule, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

func meterState(t *testing.T, objects *bpfObjects, qerID uint32) bpfMeterValue {
	t.Helper()
	key := bpfMeterKey{UpSeid: 10, QerId: qerID, Source: sideAccess}
	var value bpfMeterValue
	if err := objects.RateStates.Lookup(&key, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// countAdmitted sends packets until the first drop and returns how many
// were forwarded.
func countAdmitted(t *testing.T, program *ebpf.Program, packet []byte, limit int) int {
	t.Helper()
	for index := 0; index < limit; index++ {
		action, _, err := program.Test(packet)
		if err != nil {
			t.Fatal(err)
		}
		switch action {
		case 0:
		case 2:
			return index
		default:
			t.Fatalf("packet %d: TC action %d", index, action)
		}
	}
	return limit
}

// The kernel polices a QER's maximum bit rate like the portable SGW-U
// (TS 29.244 clause 5.4.4; internal/sgwu/dataplane policy.go allowRate):
// a full bucket holds the burst (rate x qer_burst_duration), idle time of a
// whole burst window refills it, shorter idle time adds rate x elapsed.
func TestKernelQERPolicerBurstAndRefill(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	// 32-byte payloads (256 bits) at 25.6 kbit/s: ten per 100 ms burst.
	policeTestRule(t, &objects, map[uint32]uint64{1: 25_600}, 100*time.Millisecond)
	packet := kernelTestPacket(t, false)

	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted != 10 {
		t.Fatalf("first burst admitted %d packets, want 10", admitted)
	}
	if kernelCounter(t, objects.Counters, counterRateDrops) != 1 || kernelCounter(t, objects.Counters, counterForwardedPackets) != 10 {
		t.Fatal("rate drop or forwarded packets miscounted")
	}
	time.Sleep(40 * time.Millisecond) // about four packets' worth
	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted < 3 || admitted > 6 {
		t.Fatalf("partial refill admitted %d packets, want about 4", admitted)
	}
	time.Sleep(120 * time.Millisecond) // more than the burst window
	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted != 10 {
		t.Fatalf("refilled burst admitted %d packets, want 10", admitted)
	}

	// As on the portable path, a packet larger than the burst sizes its own
	// bucket and starts it full; the next ordinary packet resets it again.
	large := policedPacket(t, 400) // 3,200 bits against a 2,560-bit burst
	for index := 0; index < 3; index++ {
		for _, current := range [][]byte{large, packet} {
			if action, _, err := objects.SgwuAccessIngress.Test(current); err != nil || action != 0 {
				t.Fatalf("round %d: %d-byte payload action %d (%v), want forwarded", index, len(current)-50, action, err)
			}
		}
	}
}

// Two rated QERs: a packet needs tokens in both, and one the second refuses
// leaves the first as it was. An empty G-PDU touches no bucket, and a
// bucket userspace never staged sends the packet to the portable path.
func TestKernelQERPolicerTwoBucketsAndMissingState(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	// QER 1 allows 20 packets per burst, QER 2 ten; both refill too slowly
	// to hide a missing refund within the test.
	policeTestRule(t, &objects, map[uint32]uint64{1: 51_200, 2: 25_600}, 100*time.Millisecond)
	packet := kernelTestPacket(t, false)
	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted != 10 {
		t.Fatalf("admitted %d packets, want the second QER's 10", admitted)
	}
	first := meterState(t, &objects, 1)
	if spent := first.Capacity - first.Tokens; spent < 10*256-64 || spent > 10*256 {
		t.Fatalf("first bucket spent %d bits for 10 admitted packets and one refused (refunded) one", spent)
	}

	empty := policedPacket(t, 0)
	before := meterState(t, &objects, 2)
	if action, _, err := objects.SgwuAccessIngress.Test(empty); err != nil || action != 0 {
		t.Fatalf("empty G-PDU action %d (%v), want forwarded", action, err)
	}
	if after := meterState(t, &objects, 2); after != before {
		t.Fatal("an empty G-PDU changed a bucket")
	}

	meter := bpfMeterKey{UpSeid: 10, QerId: 2, Source: sideAccess}
	if err := objects.RateStates.Delete(&meter); err != nil {
		t.Fatal(err)
	}
	action, output, err := objects.SgwuAccessIngress.Test(packet)
	if err != nil || action != 0 || !bytes.Equal(output, packet) {
		t.Fatalf("missing bucket: action %d (%v), want unchanged fallback", action, err)
	}
	if kernelCounter(t, objects.Counters, counterMissingMeters) != 1 {
		t.Fatal("missing bucket not counted")
	}
}

// The XDP hook polices with the same buckets; a packet it passes to the
// TCX stage for want of an XDP-capable egress has not been policed.
func TestKernelQERPolicerInXDP(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	setTestEgress(t, &objects, 1, nil)
	policeTestRule(t, &objects, map[uint32]uint64{1: 25_600}, 100*time.Millisecond)
	packet := kernelTestPacket(t, false)
	for index := 0; index < 3; index++ {
		if action, _, err := objects.SgwuAccessXdp.Test(packet); err != nil || action != xdpPass {
			t.Fatalf("egress outside egress_ports: action %d (%v), want XDP_PASS", action, err)
		}
	}
	if state := meterState(t, &objects, 1); state.LastNs != 0 {
		t.Fatal("a packet XDP passed was policed")
	}
	allowXDPEgress(t, &objects, testEgress)
	admitted := 0
	for index := 0; index < 20; index++ {
		action, _, err := objects.SgwuAccessXdp.Test(packet)
		if err != nil {
			t.Fatal(err)
		}
		if action == xdpDrop {
			break
		}
		if action != xdpRedirect {
			t.Fatalf("action %d", action)
		}
		admitted++
	}
	if admitted != 10 || kernelCounter(t, objects.Counters, counterRateDrops) != 1 {
		t.Fatalf("XDP admitted %d packets, want 10 then a counted drop", admitted)
	}
}

// Backend stages a QER's bucket before the revision that polices with it and
// removes it once no installed rule uses it; a bucket survives changes that
// keep its QER, as on the portable path.
func TestBackendQERBucketLifecycle(t *testing.T) {
	objects := loadKernelTestObjects(t)
	store := rules.NewStoreWithLimit(16)
	outerCore := rules.FTEID{TEID: 200, IP: mustTestAddr("10.253.2.2")}
	outerAccess := rules.FTEID{TEID: 400, IP: mustTestAddr("10.253.1.2")}
	created, err := store.Create(rules.Session{
		CPSEID: 1, UPSEID: 10,
		PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: mustTestAddr("10.253.1.1")}, FARID: 1, QERIDs: []uint32{1}},
			2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: mustTestAddr("10.253.2.1")}, FARID: 2, QERIDs: []uint32{1}},
		},
		FARs: map[uint32]rules.FAR{
			1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outerCore},
			2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &outerAccess},
		},
		QERs: map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, MaxUplinkBitsPerSecond: 25_600, MaxDownlinkBitsPerSecond: 64_000}},
		URRs: map[uint32]rules.URR{},
	})
	if err != nil {
		t.Fatal(err)
	}
	backend := &Backend{
		store: store, objects: objects, installed: make(map[uint64]installedSession), burst: 100 * time.Millisecond,
		access: resolvedSide{localIP: ipv4Native(mustTestAddr("10.253.1.1")), neighbours: map[netip.Addr]endpoint{
			mustTestAddr("10.253.1.2"): {ifindex: 11, localIP: ipv4Native(mustTestAddr("10.253.1.1")), remoteIP: ipv4Native(mustTestAddr("10.253.1.2"))},
		}},
		core: resolvedSide{localIP: ipv4Native(mustTestAddr("10.253.2.1")), neighbours: map[netip.Addr]endpoint{
			mustTestAddr("10.253.2.2"): {ifindex: 12, localIP: ipv4Native(mustTestAddr("10.253.2.1")), remoteIP: ipv4Native(mustTestAddr("10.253.2.2"))},
		}},
	}
	for source, localIP := range map[uint32]netip.Addr{sideAccess: mustTestAddr("10.253.1.1"), sideCore: mustTestAddr("10.253.2.1")} {
		side := bpfSideConfiguration{LocalIp: ipv4Native(localIP), Flags: 1}
		if err := objects.SideConfigurations.Update(&source, &side, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	allowed := uint8(1)
	peer := bpfPeerKey{Source: sideAccess, Ip: ipv4Native(mustTestAddr("10.253.1.2"))}
	if err := objects.AllowedPeers.Update(&peer, &allowed, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	backend.SessionChanged(created.UPSEID)
	if got := mapLength(t, objects.RateStates); got != 2 {
		t.Fatalf("buckets after create %d, want one per side", got)
	}
	packet := kernelTestPacket(t, false)
	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted != 10 {
		t.Fatalf("installed rule admitted %d packets, want 10", admitted)
	}

	// A FAR change keeps the QER: the spent bucket carries over.
	changed, err := store.Update(created.UPSEID, created.Revision, func(session *rules.Session) error {
		far := session.FARs[1]
		outer := *far.OuterHeader
		outer.TEID = 201
		far.OuterHeader = &outer
		session.FARs[1] = far
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.SessionChanged(changed.UPSEID)
	if action, _, err := objects.SgwuAccessIngress.Test(packet); err != nil || action != 2 {
		t.Fatalf("bucket did not survive the FAR change: action %d (%v)", action, err)
	}

	// Without an uplink rate only the downlink bucket remains.
	unlimited, err := store.Update(changed.UPSEID, changed.Revision, func(session *rules.Session) error {
		qer := session.QERs[1]
		qer.MaxUplinkBitsPerSecond = 0
		session.QERs[1] = qer
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.SessionChanged(unlimited.UPSEID)
	if got := mapLength(t, objects.RateStates); got != 1 {
		t.Fatalf("buckets after removing the uplink rate %d, want 1", got)
	}
	if admitted := countAdmitted(t, objects.SgwuAccessIngress, packet, 50); admitted != 50 {
		t.Fatalf("unrated uplink admitted %d of 50", admitted)
	}
	if err := store.Delete(unlimited.UPSEID, unlimited.Revision); err != nil {
		t.Fatal(err)
	}
	backend.SessionDeleted(unlimited.UPSEID)
	if got := mapLength(t, objects.RateStates); got != 0 {
		t.Fatalf("buckets after delete %d, want 0", got)
	}
	if backend.Counters().SyncFailures != 0 {
		t.Fatal("sync failures")
	}
}

func mapLength(t *testing.T, valueMap *ebpf.Map) int {
	t.Helper()
	count := 0
	iterator := valueMap.Iterate()
	var key, value []byte
	for iterator.Next(&key, &value) {
		count++
	}
	if err := iterator.Err(); err != nil {
		t.Fatal(err)
	}
	return count
}
