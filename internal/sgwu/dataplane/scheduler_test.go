package dataplane

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

func TestSharedDirectionalSchedulerContention(t *testing.T) {
	d := config.SGWUSchedulerDirection{CapacityBPS: 8_000_000, VoiceBudgetBPS: 1_000_000, SignallingBPS: 1_000_000}
	s := newDirectionScheduler(d, 32, 32_000, 1)
	batch, err := udpstats.NewSendBatch(16)
	if err != nil {
		t.Fatal(err)
	}
	out := outputBatch{wire: batch, records: make([]packetOutput, 0, 16)}
	start := time.Unix(1, 0)
	dst := netip.MustParseAddrPort("127.0.0.1:2152")
	wire := make([]byte, 1000)
	counts := map[uint8]int{}
	offer := func(qci uint8, now time.Time) bool {
		return s.enqueueBatch([]packetOutput{{wire: wire, destination: dst, payloadBytes: len(wire), started: now, matched: rules.PacketRule{QER: rules.QER{QCI: qci}}}}) == 0
	}
	var worstVoiceWait time.Duration
	for ms := 0; ms < 1000; ms++ {
		now := start.Add(time.Duration(ms) * time.Millisecond)
		// Simulate 16 input workers contesting one direction, including bulk
		// and authenticated signalling offered far beyond their fair share.
		for w := 0; w < 16; w++ {
			offer(9, now)
			offer(5, now)
		}
		if ms%8 == 0 && !offer(1, now) {
			t.Fatal("voice queue consumed by bulk")
		}
		out.reset()
		s.dequeue(0, now, &out)
		if len(out.records) > 0 {
			s.writeComplete(0, len(out.records))
		}
		for _, p := range out.records {
			qci := p.matched.QER.QCI
			counts[qci]++
			if qci == 1 && now.Sub(p.started) > worstVoiceWait {
				worstVoiceWait = now.Sub(p.started)
			}
		}
	}
	if counts[1] != 125 || counts[5] < 124 || counts[5] > 126 || counts[9] < 748 || counts[9] > 751 || worstVoiceWait > time.Millisecond {
		t.Fatalf("counts=%+v worst voice wait=%v", counts, worstVoiceWait)
	}
	t.Logf("shared 8 Mbit/s, 16 producers, 1 simulated second, packets=1000 bytes: voice=%d, signalling=%d, bulk=%d, worst voice scheduler delay=%v", counts[1], counts[5], counts[9], worstVoiceWait)
}

func TestClassSchedulerSixteenWorkersLiveGTP(t *testing.T) {
	access := netip.MustParseAddr("127.82.0.2")
	core := netip.MustParseAddr("127.82.0.3")
	enb := netip.MustParseAddr("127.82.0.4")
	pgw := netip.MustParseAddr("127.82.0.5")
	nextENB := netip.MustParseAddr("127.82.0.6")
	ue := listenTestUDP(t, enb)
	defer ue.Close()
	gw := listenTestUDP(t, pgw)
	defer gw.Close()
	store := rules.NewStore()
	d := config.SGWUSchedulerDirection{CapacityBPS: 2000000, VoiceBudgetBPS: 256000, SignallingBPS: 128000}
	c := config.SGWUScheduler{Uplink: d, Downlink: d, QueuePacketsPerClass: 32, QueueBytesPerClass: 65536}
	rateSmoke := os.Getenv("LODESTAR_LOCAL_SGWU_RATE")
	conf := &c
	batchSize := 8
	if rateSmoke != "" {
		d = config.SGWUSchedulerDirection{CapacityBPS: 3000000000, VoiceBudgetBPS: 500000000, SignallingBPS: 16000000}
		c = config.SGWUScheduler{Uplink: d, Downlink: d, QueuePacketsPerClass: 1024, QueueBytesPerClass: 1048576}
		batchSize = 64
		if rateSmoke == "baseline" {
			conf = nil
		}
	}
	f, err := Listen(Config{Access: netip.AddrPortFrom(access, GTPUPort), Core: netip.AddrPortFrom(core, GTPUPort), RequireBearerAccessPeer: true, AllowedAccessPeers: []netip.Addr{enb, nextENB}, AllowedCorePeers: []netip.Addr{pgw}, Workers: 16, PacketBatchSize: batchSize, Scheduler: conf}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	classes := []uint8{1, 5}
	for i := 0; i < 32; i++ {
		classes = append(classes, 9)
	}
	for i, qci := range classes {
		rate := uint64(1_000_000_000)
		if qci == 1 {
			rate = 128000
		}
		k := uint32(i + 1)
		r := rules.Session{UPSEID: uint64(k), CPSEID: uint64(k), PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100 + k, IP: access}, FARID: 1, QERIDs: []uint32{1}, URRIDs: []uint32{1}},
			2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300 + k, IP: core}, FARID: 2, QERIDs: []uint32{1}, URRIDs: []uint32{1}}},
			FARs: map[uint32]rules.FAR{
				1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &rules.FTEID{TEID: 200 + k, IP: pgw}},
				2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &rules.FTEID{TEID: 400 + k, IP: enb}}},
			URRs: map[uint32]rules.URR{1: {ID: 1, MeasureVolume: true}}, QERs: map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, QCI: qci, ARP: 14, MaxUplinkBitsPerSecond: rate, MaxDownlinkBitsPerSecond: rate}}}
		if _, err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx) }()
	p := []byte{0x45, 0, 0, 8, 1, 2, 3, 4}
	for i := uint32(1); i <= 3; i++ {
		if _, err := ue.WriteToUDPAddrPort(mustGPDU(t, 100+i, p), f.AccessAddr()); err != nil {
			t.Fatal(err)
		}
		assertForwarded(t, gw, 200+i, p)
		if _, err := gw.WriteToUDPAddrPort(mustGPDU(t, 300+i, p), f.CoreAddr()); err != nil {
			t.Fatal(err)
		}
		assertForwarded(t, ue, 400+i, p)
	}
	if rateSmoke != "" {
		smokeRate(t, f, ue, gw, 100, f.AccessAddr(), "uplink")
		smokeRate(t, f, gw, ue, 300, f.CoreAddr(), "downlink")
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return
	}
	// Read actual GTP-U outputs at both endpoints while 32 bulk bearers keep
	// the scheduler saturated. Mark each protected packet with a sequence.
	const intervals = 60
	const silence = 300 * time.Millisecond
	var results [2]struct {
		voice, signal map[uint32]bool
		bulk          int
		bad           bool
	}
	var readers sync.WaitGroup
	until := time.Now().Add(1600 * time.Millisecond)
	for dir, pair := range []struct {
		sock *net.UDPConn
		base uint32
	}{{gw, 200}, {ue, 400}} {
		readers.Add(1)
		go func() {
			defer readers.Done()
			res := &results[dir]
			res.voice = make(map[uint32]bool)
			res.signal = make(map[uint32]bool)
			buf := make([]byte, 2048)
			pair.sock.SetReadDeadline(until)
			for {
				n, _, err := pair.sock.ReadFromUDPAddrPort(buf)
				if err != nil {
					if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
						res.bad = true
					}
					return
				}
				if n < 16 {
					res.bad = true
					return
				}
				switch binary.BigEndian.Uint32(buf[4:8]) - pair.base {
				case 1:
					res.voice[binary.BigEndian.Uint32(buf[12:16])] = true
				case 2:
					res.signal[binary.BigEndian.Uint32(buf[12:16])] = true
				default:
					res.bulk++
				}
			}
		}()
	}
	frames := make([][2][]byte, 32)
	for i := range frames {
		k := uint32(i + 3)
		p := make([]byte, 1000)
		p[0] = 0x45
		frames[i] = [2][]byte{mustGPDU(t, 100+k, p), mustGPDU(t, 300+k, p)}
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for i := 0; i < intervals; i++ {
		<-tick.C
		for _, fr := range frames {
			if _, err := ue.WriteToUDPAddrPort(fr[0], f.AccessAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := gw.WriteToUDPAddrPort(fr[1], f.CoreAddr()); err != nil {
				t.Fatal(err)
			}
		}
		for k := uint32(1); k <= 2; k++ {
			p := make([]byte, 80)
			p[0] = 0x45
			binary.BigEndian.PutUint32(p[4:8], uint32(i))
			if _, err := ue.WriteToUDPAddrPort(mustGPDU(t, 100+k, p), f.AccessAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := gw.WriteToUDPAddrPort(mustGPDU(t, 300+k, p), f.CoreAddr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Allow the queues to drain, then end the two endpoint readers.
	time.Sleep(silence)
	ue.SetReadDeadline(time.Now())
	gw.SetReadDeadline(time.Now())
	readers.Wait()
	report := f.Counters()
	for i, d := range report.Scheduler {
		if results[i].bad || len(results[i].voice) != intervals || len(results[i].signal) != intervals || results[i].bulk == 0 || d.Classes[bulkClass].OverflowPackets == 0 || d.Classes[voiceClass].OverflowPackets != 0 || d.Classes[signalClass].OverflowPackets != 0 || d.VoiceReservedBPS != 128000 {
			t.Fatalf("%s endpoints=%+v scheduler=%+v", d.Direction, results[i], d)
		}
		totals := report.UplinkWorkerPackets
		if i == 1 {
			totals = report.DownlinkWorkerPackets
		}
		for w, n := range totals {
			if n == 0 {
				t.Fatalf("%s idle worker %d", d.Direction, w)
			}
		}
		t.Logf("%s workers=%d 2 Mbit/s capacity, voice=%d/%d, signalling=%d/%d, bulk received=%d, bulk queue overflow=%d", d.Direction, len(totals), len(results[i].voice), intervals, len(results[i].signal), intervals, results[i].bulk, d.Classes[bulkClass].OverflowPackets)
	}
	// Hold a downlink batch in userspace to reproduce a queued old FAR during
	// handover. Checks below read actual destination sockets and the class counters.
	nextUE := listenTestUDP(t, nextENB)
	defer nextUE.Close()
	waiting := func(check func() bool) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for !check() {
			if time.Now().After(deadline) {
				t.Fatal("condition timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	dqueue := f.scheduling.downlink
	dqueue.mu.Lock()
	dqueue.next = time.Now().Add(400 * time.Millisecond)
	dqueue.mu.Unlock()
	writeGPDU := func(sock *net.UDPConn, dest netip.AddrPort, teid uint32, p []byte) {
		t.Helper()
		if _, err := sock.WriteToUDPAddrPort(mustGPDU(t, teid, p), dest); err != nil {
			t.Fatal(err)
		}
	}
	writeGPDU(gw, f.CoreAddr(), 302, []byte("old-queued-far"))
	waiting(func() bool { return f.Counters().Scheduler[1].Classes[signalClass].QueuedPackets == 1 })
	// Echo is path control and is answered by the receiver without waiting
	// for a data-plane class, even while all userspace egress is held.
	for _, end := range []struct {
		s *net.UDPConn
		a netip.AddrPort
	}{{ue, f.AccessAddr()}, {gw, f.CoreAddr()}} {
		echo, err := gtpu.Marshal(gtpu.Header{Version: gtpu.Version, ProtocolType: true, Sequence: true, MessageType: gtpu.MessageEchoRequest, SequenceNumber: 77}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = end.s.WriteToUDPAddrPort(echo, end.a); err != nil {
			t.Fatal(err)
		}
		end.s.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		b := make([]byte, 128)
		n, _, err := end.s.ReadFromUDPAddrPort(b)
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := gtpu.Parse(b[:n])
		if err != nil || h.MessageType != gtpu.MessageEchoResponse || h.SequenceNumber != 77 {
			t.Fatal(h, err)
		}
	}
	current, ok := store.FindByUPSEID(2)
	if !ok {
		t.Fatal("missing bearer")
	}
	change := func(change func(*rules.Session)) {
		t.Helper()
		current, err = store.Update(current.UPSEID, current.Revision, func(s *rules.Session) error { change(s); return nil })
		if err != nil {
			t.Fatal(err)
		}
		f.SessionChanged(current.UPSEID)
	}
	change(func(v *rules.Session) {
		v.BARs = map[uint8]rules.BAR{5: {ID: 5}}
		q := v.FARs[2]
		q.ApplyAction = rules.ActionBuffer | rules.ActionNotifyControlPlane
		q.BARID = 5
		q.OuterHeader = nil
		v.FARs[2] = q
	})
	writeGPDU(gw, f.CoreAddr(), 302, []byte("signalling-while-idle"))
	waiting(func() bool { return f.Counters().BufferedPackets == 1 })
	change(func(v *rules.Session) {
		far := v.FARs[2]
		far.ApplyAction = rules.ActionForward
		far.OuterHeader = &rules.FTEID{TEID: 777, IP: nextENB}
		v.FARs[2] = far
	})
	assertForwarded(t, nextUE, 777, []byte("signalling-while-idle"))
	waiting(func() bool { return f.Counters().Scheduler[1].Classes[signalClass].StalePackets == 1 })
	ue.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var spill [100]byte
	if _, _, err = ue.ReadFromUDPAddrPort(spill[:]); err == nil {
		t.Fatal("stale handover frame delivered to old eNB")
	}
	before := f.Counters().UnauthorizedPeers
	writeGPDU(ue, f.AccessAddr(), 102, []byte("old-access"))
	waiting(func() bool { return f.Counters().UnauthorizedPeers > before })
	writeGPDU(nextUE, f.AccessAddr(), 102, []byte("new-access"))
	assertForwarded(t, gw, 202, []byte("new-access"))
	t.Log("two echo responses while egress paused, idle IMS signalling replayed to the new eNB, old queue generation discarded, old eNB rejected and new eNB accepted")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Log("16 receive workers per direction, three correctly forwarded TEIDs in both directions")
}

// Run explicitly on loopback. The generator, SGW and receiver share this host's CPUs.
func smokeRate(t *testing.T, f *Forwarder, sender, receiver *net.UDPConn, base uint32, dest netip.AddrPort, direction string) {
	t.Helper()
	const pkt = 1400
	const duration = 2 * time.Second
	tx, err := udpstats.NewReader(sender)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := udpstats.NewReader(receiver)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := udpstats.NewSendBatch(64)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rx.NewBatch(64, 2048)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, pkt)
	payload[0] = 0x45
	for n := 0; n < 64; n++ {
		batch.Append(mustGPDU(t, base+3+uint32(n%32), payload), dest)
	}
	sender.SetReadBuffer(4 << 20)
	receiver.SetReadBuffer(4 << 20)
	start := time.Now()
	stop := start.Add(duration)
	if err = receiver.SetReadDeadline(stop.Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		packets           int
		bytes             uint64
		voice, signalling int
		socketDrops       uint64
		err               error
	}
	done := make(chan result, 1)
	go func() {
		r := result{}
		for {
			n, dropped, err := rx.ReadBatch(b)
			r.socketDrops += dropped
			if err != nil {
				if e, ok := err.(net.Error); !ok || !e.Timeout() {
					r.err = err
				}
				done <- r
				return
			}
			for i := 0; i < n; i++ {
				d := &b.Datagrams[i]
				r.packets++
				r.bytes += uint64(d.N - 8)
				id := binary.BigEndian.Uint32(d.Buffer[4:8])
				if id == base+101 {
					r.voice++
				}
				if id == base+102 {
					r.signalling++
				}
			}
		}
	}()
	// Offer 3 Gb/s in 64-packet batches. Report actual input as well as output.
	before := f.Counters()
	var sent int
	var protected int
	nextVoice := start
	protectedBytes := make([]byte, 80)
	protectedBytes[0] = 0x45
	protectedFrames := [2][]byte{mustGPDU(t, base+1, protectedBytes), mustGPDU(t, base+2, protectedBytes)}
	interval := time.Duration(uint64(pkt*8*64) * uint64(time.Second) / 3_000_000_000)
	next := start
	for now := time.Now(); now.Before(stop); now = time.Now() {
		if !now.Before(nextVoice) {
			for _, fr := range protectedFrames {
				if _, err := sender.WriteToUDPAddrPort(fr, dest); err != nil {
					t.Fatal(err)
				}
			}
			protected++
			nextVoice = now.Add(20 * time.Millisecond)
		}
		if now.Before(next) {
			continue
		}
		n, err := tx.WriteBatch(batch)
		if err != nil {
			t.Fatal(err)
		}
		sent += n
		next = next.Add(interval)
		if next.Before(now.Add(-time.Millisecond)) {
			next = now
		}
	}
	r := <-done
	after := f.Counters()
	dir := 0
	if direction == "downlink" {
		dir = 1
	}
	if len(after.Scheduler) > 0 {
		for c, name := range []string{"voice", "signalling", "bulk"} {
			a, z := after.Scheduler[dir].Classes[c], before.Scheduler[dir].Classes[c]
			t.Logf("%s %s class dequeued=%d overflow=%d stale=%d", direction, name, a.DequeuedPackets-z.DequeuedPackets, a.OverflowPackets-z.OverflowPackets, a.StalePackets-z.StalePackets)
		}
	}
	t.Logf("%s ingressSocketDrops=%d receiverSocketDrops=%d queueAndSendDrops=%d qerRateDrops=%d", direction, after.AccessSocketDrops-before.AccessSocketDrops+after.CoreSocketDrops-before.CoreSocketDrops, r.socketDrops, after.QueueFullDrops-before.QueueFullDrops, after.QERRateDrops-before.QERRateDrops)
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Logf("%s local loopback target=3Gbit/s, offered=%.3f Gbit/s received=%.3f Gbit/s ipPayloadBytes=%d voice=%d/%d signalling=%d/%d", direction, float64(sent*pkt*8)/duration.Seconds()/1e9, float64(r.bytes*8)/duration.Seconds()/1e9, r.bytes, r.voice, protected, r.signalling, protected)
}

// Independent writers share all three clocks and the bounded class queue.
// Pinning each tunnel to one writer also preserves FIFO order within that tunnel.
func TestParallelSchedulerSharesBudgetAndOrdersTunnels(t *testing.T) {
	const workers = 16
	const frameSize = 1000
	d := config.SGWUSchedulerDirection{CapacityBPS: 8_000_000, VoiceBudgetBPS: 1_000_000, SignallingBPS: 1_000_000}
	s := newDirectionScheduler(d, 128, frameSize*128, workers)
	dst := netip.MustParseAddrPort("127.0.0.1:2152")
	start := time.Unix(1, 0)
	type flow struct {
		qci  uint8
		teid uint32
	}
	seq := map[flow]uint32{}
	last := map[flow]uint32{}
	lanesUsed := map[int]bool{}
	classCounts := map[uint8]int{}
	offer := func(qci uint8, teid uint32, now time.Time) int {
		k := flow{qci, teid}
		seq[k]++
		wire := make([]byte, frameSize)
		binary.BigEndian.PutUint32(wire, seq[k])
		p := packetOutput{wire: wire, destination: dst, payloadBytes: len(wire), started: now, matched: rules.PacketRule{QER: rules.QER{QCI: qci}, PDR: rules.PDR{LocalFTEID: rules.FTEID{TEID: teid}}}}
		drops := s.enqueueBatch([]packetOutput{p})
		// The receiver must be able to recycle its datagram immediately.
		clear(wire)
		return drops
	}
	batch, err := udpstats.NewSendBatch(16)
	if err != nil {
		t.Fatal(err)
	}
	out := outputBatch{wire: batch, records: make([]packetOutput, 0, 16)}
	for ms := 0; ms < 1000; ms++ {
		now := start.Add(time.Duration(ms) * time.Millisecond)
		for i := 0; i < 32; i++ {
			offer(9, uint32(3+i), now)
		}
		offer(5, 2, now)
		if ms%8 == 0 && offer(1, 1, now) != 0 {
			t.Fatal("lost voice admission")
		}
		// Rotate the first worker. A lane that encounters a pending protected
		// packet may retry once that packet's owning lane has been scheduled.
		for pass := 0; pass < 2; pass++ {
			for w := 0; w < workers; w++ {
				worker := (ms + w) % workers
				out.reset()
				s.dequeue(worker, now, &out)
				if len(out.records) > 0 {
					s.writeComplete(worker, len(out.records))
				}
				for _, p := range out.records {
					k := flow{p.matched.QER.QCI, p.matched.PDR.LocalFTEID.TEID}
					n := binary.BigEndian.Uint32(p.wire)
					if n <= last[k] || s.laneFor(p) != worker {
						t.Fatalf("out of order or wrong lane: %+v seq %d after %d on worker %d", k, n, last[k], worker)
					}
					if k.qci == 1 && now.Sub(p.started) > time.Millisecond {
						t.Fatalf("voice delayed %s", now.Sub(p.started))
					}
					last[k] = n
					lanesUsed[worker] = true
					classCounts[k.qci]++
					s.release(p.frame)
				}
			}
		}
		if s.queues[bulkClass].size > 128 || s.queues[bulkClass].bytes > 128*frameSize {
			t.Fatal("aggregate queue limit exceeded")
		}
	}
	if len(lanesUsed) != workers || classCounts[1] != 125 || classCounts[5] < 124 || classCounts[5] > 126 || classCounts[9] < 748 || classCounts[9] > 751 {
		t.Fatalf("parallel class accounting: writers=%d counts=%+v", len(lanesUsed), classCounts)
	}
}

func TestDirectWriteCannotPassInFlightOrPriority(t *testing.T) {
	d := config.SGWUSchedulerDirection{CapacityBPS: 8_000_000, VoiceBudgetBPS: 1_000_000, SignallingBPS: 1_000_000}
	s := newDirectionScheduler(d, 16, 16000, 16)
	start := time.Unix(1, 0)
	packet := func(qci uint8, teid uint32, seq byte) packetOutput {
		raw := make([]byte, 1000)
		raw[0] = seq
		return packetOutput{wire: raw, destination: netip.MustParseAddrPort("127.0.0.1:2152"), payloadBytes: len(raw), matched: rules.PacketRule{PDR: rules.PDR{LocalFTEID: rules.FTEID{TEID: teid}}, QER: rules.QER{QCI: qci}}}
	}
	batch := func() *outputBatch {
		b, err := udpstats.NewSendBatch(16)
		if err != nil {
			t.Fatal(err)
		}
		return &outputBatch{wire: b, records: make([]packetOutput, 0, 16)}
	}
	first := packet(9, 3, 1)
	second := packet(9, 3, 2)
	third := packet(9, 3, 3)
	voice := packet(1, 7, 42)
	worker, priorityWorker := s.laneFor(first), s.laneFor(voice)
	if worker == priorityWorker {
		t.Fatal("fixture needs separate writers")
	}
	direct, queued := batch(), batch()
	s.offerFromReader(worker, []packetOutput{first, second}, start, direct)
	if len(direct.records) != 1 || direct.records[0].frame != nil || &direct.records[0].wire[0] != &first.wire[0] {
		t.Fatal("expected one borrowed in-budget packet")
	}
	// A waking sender must wait for the kernel write to finish, even though
	// the second receive buffer has already been copied to the shared queue.
	s.dequeue(worker, start.Add(time.Millisecond), queued)
	if len(queued.records) != 0 {
		t.Fatal("queued write overtook direct write")
	}
	s.writeComplete(worker, 1)
	s.dequeue(worker, start.Add(time.Millisecond), queued)
	if len(queued.records) != 1 || queued.records[0].wire[0] != 2 || queued.records[0].frame == nil {
		t.Fatal("missing queued remainder")
	}
	// The reverse race (new receive while queued packets are in flight)
	// includes the path used by SessionChanged to release idle downlink data.
	direct.reset()
	s.offerFromReader(worker, []packetOutput{third}, start.Add(2*time.Millisecond), direct)
	if len(direct.records) != 0 {
		t.Fatal("direct write overtook scheduled write")
	}
	s.enqueueBatch([]packetOutput{voice})
	s.release(queued.records[0].frame)
	s.writeComplete(worker, 1)
	queued.reset()
	if delay := s.dequeue(worker, start.Add(2*time.Millisecond), queued); delay <= 0 || len(queued.records) != 0 {
		t.Fatal("bulk took globally eligible voice capacity")
	}
	s.dequeue(priorityWorker, start.Add(2*time.Millisecond), queued)
	if len(queued.records) != 1 || queued.records[0].wire[0] != 42 {
		t.Fatal("voice missing at its own writer")
	}
	s.release(queued.records[0].frame)
	s.writeComplete(priorityWorker, 1)
	queued.reset()
	s.dequeue(worker, start.Add(3*time.Millisecond), queued)
	if len(queued.records) != 1 || queued.records[0].wire[0] != 3 {
		t.Fatal("bulk order changed after protected frame")
	}
	s.release(queued.records[0].frame)
	s.writeComplete(worker, 1)
}

// Linux sendmmsg returns a successful prefix before reporting EMSGSIZE. Both
// GTP control bytes and forwarded bytes must keep their original meanings.
func TestTransmitCountersWithShortKernelBatch(t *testing.T) {
	sock := listenTestUDP(t, netip.MustParseAddr("127.85.0.2"))
	defer sock.Close()
	peer := listenTestUDP(t, netip.MustParseAddr("127.85.0.3"))
	defer peer.Close()
	writer, err := udpstats.NewReader(sock)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := udpstats.NewSendBatch(4)
	if err != nil {
		t.Fatal(err)
	}
	dst := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	out := outputBatch{wire: wire, records: make([]packetOutput, 0, 4)}
	now := time.Now().Add(-time.Millisecond)
	for i, n := range []int{108, 16, 65536, 108} {
		if !out.append(packetOutput{wire: make([]byte, n), destination: dst, payloadBytes: 100, source: rules.SourceAccess, forwarded: i != 1, started: now}) {
			t.Fatal("failed to construct batch")
		}
	}
	f := &Forwarder{policy: newPolicyEngine(time.Millisecond)}
	if n := f.writeOutputBatch(writer, &out, rules.DestinationCore); n != 2 {
		t.Fatalf("sent %d, want 2", n)
	}
	m := &f.metrics
	if m.coreTXPackets.Load() != 2 || m.coreTXBytes.Load() != 124 || m.forwardedPackets.Load() != 1 || m.forwardedBytes.Load() != 100 ||
		m.uplinkBytes.Load() != 100 || m.downlinkBytes.Load() != 0 || m.queueFullDrops.Load() != 2 || m.droppedPackets.Load() != 2 || m.latencyMaxMicros.Load() < 1000 {
		t.Fatal("short-write counter mismatch")
	}
	var samples uint64
	for i := range m.latencyBuckets {
		samples += m.latencyBuckets[i].Load()
	}
	if samples != 1 {
		t.Fatalf("expected one observed forwarded packet, got %d", samples)
	}
}

func TestOptionalBulkQueuePreservesPriorityBounds(t *testing.T) {
	for _, test := range []struct {
		name         string
		limits       *config.SGWUQueueLimits
		bulkAccepted int
		packetBytes  int
	}{
		{"default", nil, 2, 700},
		{"packet-bound", &config.SGWUQueueLimits{Packets: 4, Bytes: 4096}, 4, 700},
		{"byte-bound", &config.SGWUQueueLimits{Packets: 8, Bytes: 4096}, 5, 800},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := config.SGWUSchedulerDirection{CapacityBPS: 8_000_000, VoiceBudgetBPS: 1_000_000, SignallingBPS: 1_000_000, BulkQueue: test.limits}
			s := newDirectionScheduler(d, 2, 2048, 4)
			for _, class := range []struct {
				qci      uint8
				capacity int
			}{{9, test.bulkAccepted}, {1, 2}, {5, 2}} {
				for i := 0; i <= class.capacity; i++ {
					p := packetOutput{wire: make([]byte, test.packetBytes), matched: rules.PacketRule{PDR: rules.PDR{LocalFTEID: rules.FTEID{TEID: uint32(i + 1)}}, QER: rules.QER{QCI: class.qci}}}
					drops := s.enqueueBatch([]packetOutput{p})
					if (drops == 0) != (i < class.capacity) {
						t.Fatalf("QCI %d packet %d drops %d, capacity %d", class.qci, i, drops, class.capacity)
					}
				}
			}
		})
	}
}
