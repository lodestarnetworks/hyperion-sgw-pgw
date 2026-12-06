package gateway

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Two PDNs share the same S11 tunnel. The MME uses an ephemeral command
// source port distinct from its well-known GTP port.
type subscribedTest struct {
	t        *testing.T
	mme, pgw *net.UDPConn
	g        *Gateway
	cfg      Config
	store    *session.Store
	cancel   context.CancelFunc
	done     chan struct{}
}

func subscribedSocket(t *testing.T, ip string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func newSubscribedTest(t *testing.T) *subscribedTest {
	t.Helper()
	x := &subscribedTest{t: t, mme: subscribedSocket(t, "127.86.0.9"), pgw: subscribedSocket(t, "127.86.0.2"), store: session.NewStore()}
	for n, apn := range []string{"internet", "ims"} {
		createDeleteTestSession(t, x.store, netip.MustParseAddr("127.86.0.9"), apn, uint32(n))
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	tx := gtptransport.DefaultConfig()
	tx.RetransmitTimeout = 400 * time.Millisecond
	x.cfg = Config{S11Listen: netip.MustParseAddrPort("127.86.0.1:0"), S11Advertise: netip.MustParseAddr("127.86.0.1"), S5Listen: netip.MustParseAddrPort("127.86.0.3:0"), S5Advertise: netip.MustParseAddr("127.86.0.3"), PGWControl: x.pgw.LocalAddr().(*net.UDPAddr).AddrPort(), SGWUAccessIP: netip.MustParseAddr("127.86.0.4"), SGWUCoreIP: netip.MustParseAddr("127.86.0.5"), AllowedMME: []netip.Addr{netip.MustParseAddr("127.86.0.9")}, Transport: tx, ProcedureTimeout: 2 * time.Second, SubscriberSalt: []byte("only-synthetic-subscribers"), HSSSubscribedAPNAMBR: true, G5LedgerPath: filepath.Join(dir, "state.g5"), CommandLedgerIdentity: []byte("synthetic-owner")}
	x.start()
	t.Cleanup(x.stop)
	return x
}
func (x *subscribedTest) start() {
	x.t.Helper()
	var err error
	x.g, err = New(x.cfg, x.store, &recoveryUserPlane{})
	if err != nil {
		x.t.Fatal(err)
	}
	x.cfg.S11Listen, x.cfg.S5Listen = x.g.S11Addr(), x.g.S5Addr()
	ctx, cancel := context.WithCancel(context.Background())
	x.cancel = cancel
	ch := make(chan struct{})
	x.done = ch
	go func(g *Gateway) { defer close(ch); _ = g.Serve(ctx) }(x.g)
}
func (x *subscribedTest) stop() {
	if x.done == nil {
		return
	}
	x.cancel()
	select {
	case <-x.done:
	case <-time.After(2 * time.Second):
		x.t.Fatal("gateway did not stop")
	}
	x.done = nil
}
func subscribedSend(t *testing.T, c *net.UDPConn, dest netip.AddrPort, m gtpv2.Message) {
	t.Helper()
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.WriteToUDPAddrPort(b, dest); err != nil {
		t.Fatal(err)
	}
}
func subscribedRead(t *testing.T, c *net.UDPConn, from netip.AddrPort, typ uint8) gtpv2.Message {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	for {
		n, addr, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("waiting for type %d: %v", typ, err)
		}
		m, err := gtpv2.ParseMessage(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if m.Header.MessageType == gtpv2.MessageEchoRequest {
			continue
		}
		if addr != from || m.Header.MessageType != typ {
			t.Fatalf("want %d from %s; received %d from %s", typ, from, m.Header.MessageType, addr)
		}
		return m
	}
}
func subscribedQuiet(t *testing.T, c *net.UDPConn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	var buf [4096]byte
	for {
		n, _, err := c.ReadFromUDPAddrPort(buf[:])
		if n == 0 {
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatalf("unexpected read: %v", err)
			}
			return
		}
		if m, e := gtpv2.ParseMessage(buf[:n]); e != nil || m.Header.MessageType != gtpv2.MessageEchoRequest {
			t.Fatalf("unexpected transmission, type %d error %v", m.Header.MessageType, e)
		}
	}
}
func subscribedTestMsg(typ uint8, teid, seq uint32, ebi uint8, ul, dl uint64) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: typ, TEID: teid, SequenceNumber: seq}, IEs: subscribedRateIEs(ebi, ul, dl)}
}
func (x *subscribedTest) command(seq uint32, ebi uint8) (gtpv2.Message, gtpv2.Message) {
	x.t.Helper()
	cmd := subscribedTestMsg(gtpv2.MessageModifyBearerCommand, deleteTestS11TEID, seq, ebi, 8_000_000, 12_000_000)
	subscribedSend(x.t, x.mme, x.g.S11Addr(), cmd)
	s5 := subscribedRead(x.t, x.pgw, x.g.S5Addr(), gtpv2.MessageModifyBearerCommand)
	index := uint32(ebi - 5)
	f, ok := s5.Find(gtpv2.IEFTEID, 0)
	ep, err := f.FTEID()
	if !ok || err != nil || ep.TEID != deleteTestS5Base+index || ep.InterfaceType != gtpv2.InterfaceS5S8SGWGTPC || ep.IPv4 != x.g.S5Addr().Addr() || s5.Header.TEID != deleteTestPGWBase+index || s5.Header.SequenceNumber < 1<<23 {
		x.t.Fatalf("wrong S5 owner or command sequence %+v %+v (%v)", s5.Header, ep, err)
	}
	return cmd, s5
}
func TestSubscribedAMBRCommandGrantRestartAndReplay(t *testing.T) {
	x := newSubscribedTest(t)
	cmd, s5 := x.command(0x87ae01, 6)
	trigger := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base+1, s5.Header.SequenceNumber, 6, 3_000_000, 7_000_000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), trigger)
	granted := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageUpdateBearerRequest)
	ebi, ul, dl, cause := subscribedFields(granted)
	if cause != 0 || ebi != 6 || ul != 3_000_000 || dl != 7_000_000 || granted.Header.TEID != deleteTestMMETEID || granted.Header.SequenceNumber != cmd.Header.SequenceNumber {
		t.Fatalf("wrong access grant: EBI %d rates %d/%d, header %+v", ebi, ul, dl, granted.Header)
	}
	// Restart at the ambiguous boundary before the MME confirms its outcome.
	x.stop()
	x.start()
	recovered := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageUpdateBearerRequest)
	if subscribedHash(granted) != subscribedHash(recovered) {
		t.Fatal("gateway changed the already-issued access grant")
	}
	response := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, deleteTestS11TEID, gtpv2.CauseRequestAccepted, 6)
	response.Header.SequenceNumber = cmd.Header.SequenceNumber
	subscribedSend(t, x.mme, x.g.S11Addr(), *response)
	result := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	c, err := messageCause(result)
	if err != nil || c != gtpv2.CauseRequestAccepted || result.Header.TEID != deleteTestPGWBase+1 || result.Header.SequenceNumber != s5.Header.SequenceNumber {
		t.Fatalf("wrong PGW outcome %+v", result)
	}
	if _, _, err := result.AcceptedBearerContext(6); err != nil {
		t.Fatal(err)
	}
	x.stop()
	x.start()
	subscribedSend(t, x.pgw, x.g.S5Addr(), trigger)
	dup := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	if subscribedHash(dup) != subscribedHash(result) {
		t.Fatal("persistent SGW outcome changed")
	}
	subscribedSend(t, x.mme, x.g.S11Addr(), cmd)
	subscribedQuiet(t, x.mme)
	changed := trigger
	changed.IEs = subscribedRateIEs(6, 1_000_000, 1_000_000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), changed)
	subscribedQuiet(t, x.pgw)
}
func TestSubscribedAMBRCommandRefusals(t *testing.T) {
	x := newSubscribedTest(t)
	cmd, s5 := x.command(0x800110, 5)
	refusal := subscribedFailure(deleteTestS5Base, gtpv2.CauseRequestRejected)
	refusal.Header.SequenceNumber = s5.Header.SequenceNumber
	subscribedSend(t, x.pgw, x.g.S5Addr(), *refusal)
	got := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageModifyBearerFailureIndication)
	c, err := messageCause(got)
	if err != nil || c != gtpv2.CauseRequestRejected || got.Header.SequenceNumber != cmd.Header.SequenceNumber || got.Header.TEID != deleteTestMMETEID {
		t.Fatal(got)
	}
	cmd, s5 = x.command(0x800111, 6)
	foreign := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base+1, s5.Header.SequenceNumber, 5, 1_000_000, 1_000_000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), foreign)
	negative := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	if c, _ := messageCause(negative); c < 64 {
		t.Fatalf("accepted wrong EBI: %d", c)
	}
	failed := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageModifyBearerFailureIndication)
	if failed.Header.SequenceNumber != cmd.Header.SequenceNumber {
		t.Fatal("failed to identify original MME command")
	}
	x.stop()
	x.start()
	subscribedSend(t, x.pgw, x.g.S5Addr(), foreign)
	if cached := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse); subscribedHash(cached) != subscribedHash(negative) {
		t.Fatal("S5 refusal changed")
	}
	subscribedSend(t, x.mme, x.g.S11Addr(), cmd)
	if cached := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageModifyBearerFailureIndication); subscribedHash(cached) != subscribedHash(failed) {
		t.Fatal("S11 refusal changed")
	}
}

func TestSubscribedAMBRDelayedOutcomeAfterMalformedReply(t *testing.T) {
	x := newSubscribedTest(t)
	cmd, s5 := x.command(0x898989, 6)
	trigger := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base+1, s5.Header.SequenceNumber, 6, 600_000, 5_000_000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), trigger)
	_ = subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageUpdateBearerRequest)
	wrong := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, deleteTestS11TEID, gtpv2.CauseRequestAccepted, 5)
	wrong.Header.SequenceNumber = cmd.Header.SequenceNumber
	subscribedSend(t, x.mme, x.g.S11Addr(), *wrong)
	subscribedQuiet(t, x.pgw)
	if x.g.Counters().PendingSubscribedRates != 1 {
		t.Fatal("unexpected radio result cleared the durable rate command")
	}
	// A separate low-sequence PGW rate change must not overtake the
	// still-ambiguous access transaction.
	competing := trigger
	competing.Header.SequenceNumber = 55
	subscribedSend(t, x.pgw, x.g.S5Addr(), competing)
	refused := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	if c, _ := messageCause(refused); c != gtpv2.CauseRequestRejected || refused.Header.SequenceNumber != 55 {
		t.Fatalf("overlap escaped the PDN fence: %+v", refused)
	}
	late := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, deleteTestS11TEID, gtpv2.CauseRequestAccepted, 6)
	late.Header.SequenceNumber = cmd.Header.SequenceNumber
	subscribedSend(t, x.mme, x.g.S11Addr(), *late)
	completed := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	if c, _ := messageCause(completed); c != gtpv2.CauseRequestAccepted || completed.Header.SequenceNumber != s5.Header.SequenceNumber {
		t.Fatal("delayed radio outcome mapped to the wrong S5 transaction")
	}
	if x.g.Counters().PendingSubscribedRates != 0 {
		t.Fatal("settled radio outcome retained its PDN fence")
	}
}

func TestSubscribedAMBRLateFirstGrantReturnsBothFailures(t *testing.T) {
	x := newSubscribedTest(t)
	x.g.g5.mu.Lock()
	x.g.g5.now = func() time.Time { return time.Now().Add(-12 * time.Second) }
	x.g.g5.mu.Unlock()
	cmd, s5 := x.command(0x800066, 5)
	trigger := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base, s5.Header.SequenceNumber, 5, 4_000_000, 7_000_000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), trigger)
	pgw := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	mme := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageModifyBearerFailureIndication)
	mc, _ := messageCause(mme)
	pc, _ := messageCause(pgw)
	if mc != gtpv2.CauseNoResourcesAvailable || pc != mc || mme.Header.SequenceNumber != cmd.Header.SequenceNumber || pgw.Header.SequenceNumber != trigger.Header.SequenceNumber || x.g.Counters().PendingSubscribedRates != 0 {
		t.Fatal("late, unpublished grant left a false access result or pending transaction")
	}
	subscribedQuiet(t, x.mme)
}
func TestSubscribedAMBRConfigRouteWithDifferentPGWControlAddress(t *testing.T) {
	x := newSubscribedTest(t)
	pdn, _ := x.store.FindByS5TEID(deleteTestS5Base)
	_, err := x.store.Update(pdn.ID, pdn.Revision, func(s *session.Session) error {
		s.PGWControl.IP = netip.MustParseAddr("127.86.0.22")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd, s5 := x.command(0x8a0a0a, 5)
	fail := subscribedFailure(deleteTestS5Base, gtpv2.CauseRequestRejected)
	fail.Header.SequenceNumber = s5.Header.SequenceNumber
	subscribedSend(t, x.pgw, x.g.S5Addr(), *fail)
	mme := subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageModifyBearerFailureIndication)
	if mme.Header.SequenceNumber != cmd.Header.SequenceNumber {
		t.Fatal("multi-homed control transaction mismatch")
	}
}
