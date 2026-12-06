package gateway_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Run in a private loopback-only network namespace. Both SGW roles are external
// executables. The S11 Command/100 peer writes independent wire datagrams.
func TestExternalDeleteBearerCommand(t *testing.T) {
	bin := os.Getenv("G6_SGW_BIN")
	if bin == "" {
		t.Skip("requires both native SGW binaries and a private network namespace")
	}
	devices, err := net.Interfaces()
	if err != nil || len(devices) != 1 || devices[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("run inside isolated loopback-only namespace")
	}
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) { externalDeleteBearerCommand(t, bin, enabled) })
	}
}

func externalDeleteBearerCommand(t *testing.T, bin string, enabled bool) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ip := netip.MustParseAddr
	ap := netip.MustParseAddrPort
	s11, s5 := ap("10.209.1.1:2123"), ap("10.209.2.1:2123")
	mmeIP, pgwIP, enbIP, corePeer := ip("10.209.1.2"), ip("10.209.2.2"), ip("10.209.4.2"), ip("10.209.5.2")
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	start := func(role, cfg string) func() {
		t.Helper()
		path := filepath.Join(dir, role+".yaml")
		must(os.WriteFile(path, []byte(cfg), 0600))
		logpath := filepath.Join(dir, role+".log")
		log, err := os.Create(logpath)
		must(err)
		c := exec.Command(filepath.Join(bin, role), "-config", path)
		c.Stdout = log
		c.Stderr = log
		must(c.Start())
		var once sync.Once
		stop := func() {
			once.Do(func() {
				_ = c.Process.Kill()
				_ = c.Wait()
				_ = log.Close()
				if t.Failed() {
					data, _ := os.ReadFile(logpath)
					t.Logf("%s: %s", role, data)
				}
			})
		}
		t.Cleanup(stop)
		return stop
	}
	start("sgw-u", `management_listen: 10.209.6.2:8081
pfcp_listen: 10.209.3.2:8805
pfcp_advertise: 10.209.3.2
allowed_sgwc: [10.209.3.1]
access_gtpu_listen: 10.209.4.1:2152
allowed_access_peers: [10.209.4.2]
core_gtpu_listen: 10.209.5.1:2152
allowed_core_peers: [10.209.5.2]
`)
	cpConfig := fmt.Sprintf(`management_listen: 10.209.6.1:8080
sgwu_metrics_url: http://10.209.6.2:8081
s11_listen: 10.209.1.1:2123
s11_advertise: 10.209.1.1
allowed_mme: [10.209.1.2]
s5_listen: 10.209.2.1:2123
s5_advertise: 10.209.2.1
pgw_control: 10.209.2.2:2123
pfcp_listen: 10.209.3.1:8805
pfcp_advertise: 10.209.3.1
pfcp_remote: 10.209.3.2:8805
sgwu_access_ip: 10.209.4.1
sgwu_core_ip: 10.209.5.1
subscriber_salt: public-standard-peer-test
state_file: %s/sgwc.wal
mme_dedicated_bearer_delete: %t
`, dir, enabled)
	stopControl := start("sgw-c", cpConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	var pgw *gt.Endpoint
	var refused atomic.Bool
	var commands atomic.Int32
	type receipt struct {
		seq uint32
		msg gtpv2.Message
		err error
	}
	results := make(chan receipt, 4)
	model := &fakePGW{controlIP: pgwIP, userIP: corePeer, controlTEID: 0x7100, userTEID: 0x7200}
	pgw, err := gt.Listen(netip.AddrPortFrom(pgwIP, 2123), func(parent context.Context, peer netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		if m.Header.MessageType != gtpv2.MessageDeleteBearerCommand {
			return model.handle(parent, peer, m)
		}
		commands.Add(1)
		if peer != s5 || m.Header.TEID != model.controlTEID || m.Header.SequenceNumber < 1<<23 {
			return nil, fmt.Errorf("S5 command has incorrect tuple or TEID")
		}
		children, err := mustBearerChildrenNoTest(m)
		if err != nil {
			return nil, err
		}
		ei, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		e, err := ei.EBI()
		if !ok || err != nil || e != 7 {
			return nil, fmt.Errorf("unexpected S5 EBI")
		}
		sgw := model.sgwControlTunnel(t, 5)
		advertised, err := mustFTEIDNoTestE(m.IEs, 0)
		if err != nil || advertised != sgw {
			return nil, fmt.Errorf("S5 command did not use last SGW Sender F-TEID")
		}
		rans := gtpv2.FindAllIEs(children, 172, 0)
		if len(rans) != 1 || !bytes.Equal(rans[0].Value, []byte{0x30, 36}) {
			return nil, fmt.Errorf("missing grouped NAS release cause")
		}
		if _, ok := m.Find(217, 0); ok {
			return nil, fmt.Errorf("S11-only PSCell ID on S5")
		}
		if refused.Load() {
			c := gtpv2.NewCauseIE(gtpv2.CauseRequestRejected, 0)
			group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ei, c)
			return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: sgw.TEID, MessageType: 67}, IEs: []gtpv2.IE{c, group}}, nil
		}
		del, _ := gtpv2.NewEBIIE(7, 1)
		res, err := pgw.DoTriggeredDeleteBearer(parent, peer, m.Header.SequenceNumber, gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: sgw.TEID, MessageType: 99}, IEs: []gtpv2.IE{del}})
		results <- receipt{m.Header.SequenceNumber, res, err}
		return nil, nil
	}, gt.DefaultConfig())
	must(err)
	go pgw.Serve(ctx)
	defer pgw.Close()
	const mmeTEID = 0x6701
	mmeModel := newFakeMME(enbIP, mmeTEID)
	mme, err := gt.Listen(netip.AddrPortFrom(mmeIP, 2123), mmeModel.handle, testGTPTransport())
	must(err)
	go mme.Serve(ctx)
	defer mme.Close()
	ready := func() {
		t.Helper()
		for deadline := time.Now().Add(7 * time.Second); ; {
			_, err := mme.Do(ctx, s11, gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: 1}})
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("SGW-C did not start: %v", err)
			}
		}
	}
	ready()
	do := func(ep *gt.Endpoint, dest netip.AddrPort, m gtpv2.Message) gtpv2.Message {
		t.Helper()
		r, err := ep.Do(ctx, dest, m)
		must(err)
		assertAccepted(t, r)
		return r
	}
	created := do(mme, s11, createSessionRequest(t, mmeIP, mmeTEID, 5))
	cp := mustFTEID(t, created.IEs, 0)
	mmeModel.setSGWControlTEID(cp.TEID)
	defaultAccess := mustFTEID(t, mustBearerChildren(t, created), 0)
	do(mme, s11, modifyBearerRequest(t, cp.TEID, enbIP, 0x2005, 5))
	e7, _ := gtpv2.NewEBIIE(7, 0)
	linked, _ := gtpv2.NewEBIIE(5, 0)
	remote := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 0x7707, IPv4: corePeer}
	user, _ := gtpv2.NewFTEIDIE(1, remote)
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 1, 2, 8_000_000, 12_000_000, 3_000_000, 4_000_000)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}}, gtpv2.IE{Type: gtpv2.IEBearerTFT, Value: []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}}, user, qos)
	cbr := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 95, TEID: model.sgwControlTunnel(t, 5).TEID}, IEs: []gtpv2.IE{linked, bearer}}
	r := do(pgw, s5, cbr)
	dedicatedCore := mustFTEID(t, mustBearerChildren(t, r), 2)
	dedicatedAccess := mmeModel.sgwAccessTunnel(t, 7)
	enb, remoteU := listenUDP(t, enbIP, 2152), listenUDP(t, corePeer, 2152)
	defer enb.Close()
	defer remoteU.Close()
	accessSock, coreSock := ap("10.209.4.1:2152"), ap("10.209.5.1:2152")
	payload := []byte{0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1, 7, 6, 66, 99}

	silent := func(conn *net.UDPConn) {
		t.Helper()
		must(conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond)))
		buf := make([]byte, 2048)
		for {
			n, _, err := conn.ReadFromUDP(buf)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return
			}
			must(err)
			h, _, err := gtpu.Parse(buf[:n])
			must(err)
			if h.MessageType != 26 {
				t.Fatalf("withdrawn tunnel emitted GTP-U type %d", h.MessageType)
			}
		}
	}
	tagged := func(a, c gtpv2.FTEID, peerUL, peerDL uint32, present bool) {
		t.Helper()
		sendGPDU(t, enb, accessSock, a.TEID, payload)
		sendGPDU(t, remoteU, coreSock, c.TEID, payload)
		if present {
			assertGPDU(t, remoteU, peerUL, payload)
			assertGPDU(t, enb, peerDL, payload)
		} else {
			silent(remoteU)
			silent(enb)
		}
	}

	tagged(dedicatedAccess, dedicatedCore, remote.TEID, 0x20000007, true)
	raw := listenUDP(t, mmeIP, 0)
	defer raw.Close()
	if raw.LocalAddr().(*net.UDPAddr).Port == 2123 {
		t.Fatal("command initiator must use a distinct port")
	}
	group7, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, e7, gtpv2.IE{Type: 172, Value: []byte{0x30, 36}})
	cmd := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 66, SequenceNumber: 0x812304, TEID: cp.TEID}, IEs: []gtpv2.IE{group7}}
	rejected := func(m gtpv2.Message, want uint8) {
		t.Helper()
		writePeerWire(t, raw, s11, m)
		answer, _ := readPeerWire(t, raw)
		c, _ := answer.Find(gtpv2.IECause, 0)
		cc, err := c.Cause()
		if err != nil || cc.Value != want || answer.Header.MessageType != 67 || answer.Header.TEID != mmeTEID || answer.Header.SequenceNumber != m.Header.SequenceNumber {
			t.Fatalf("bad failure %v cause %v", answer.Header, cc.Value)
		}
	}
	if !enabled {
		rejected(cmd, 68)
		if commands.Load() != 0 {
			t.Fatal("legacy gateway sent S5 command")
		}
		tagged(dedicatedAccess, dedicatedCore, remote.TEID, 0x20000007, true)
		t.Log("opt-in OFF: S11 67/#68, S5 commands 0, QCI1 data both directions retained")
		return
	}
	guard := cmd.Clone()
	guard.Header.SequenceNumber--
	guard.IEs[0], _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, linked)
	rejected(guard, 68)
	guard.Header.SequenceNumber--
	guard.IEs = append(guard.IEs, group7)
	rejected(guard, 68)
	if commands.Load() != 0 {
		t.Fatal("default or multi-EBI reached PGW")
	}
	refused.Store(true)
	guard = cmd.Clone()
	guard.Header.SequenceNumber++
	rejected(guard, 94)
	refused.Store(false)
	tagged(dedicatedAccess, dedicatedCore, remote.TEID, 0x20000007, true)
	writePeerWire(t, raw, s11, cmd)
	reply, w1 := readPeerWire(t, raw)
	marked, _ := reply.Find(gtpv2.IEEBI, 1)
	mark, err := marked.EBI()
	if err != nil || mark != 7 || reply.Header.MessageType != 99 || reply.Header.TEID != mmeTEID || reply.Header.SequenceNumber != cmd.Header.SequenceNumber {
		t.Fatalf("wrong triggered S11 request: %+v", reply.Header)
	}
	writePeerWire(t, raw, s11, cmd)
	_, w2 := readPeerWire(t, raw)
	if !bytes.Equal(w1, w2) {
		t.Fatal("command replay changed S11 response")
	}
	c := gtpv2.NewCauseIE(16, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, e7, c)
	writePeerWire(t, raw, s11, gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 100, SequenceNumber: cmd.Header.SequenceNumber, TEID: cp.TEID}, IEs: []gtpv2.IE{c, group}})
	select {
	case final := <-results:
		must(final.err)
		assertAccepted(t, final.msg)
		if final.seq < 1<<23 || final.msg.Header.SequenceNumber != final.seq || final.msg.Header.TEID != model.controlTEID || commands.Load() != 2 {
			t.Fatal("incorrect S5 correlation or command count")
		}
	case <-ctx.Done():
		t.Fatal("no S5 100")
	}
	tagged(dedicatedAccess, dedicatedCore, remote.TEID, 0x20000007, false)
	tagged(defaultAccess, model.createdSGWUserTunnel(t, 5), model.userTEID, 0x2005, true)
	t.Log("opt-in ON: single EBI7 66/99/100 on S11 and S5, original MME UDP port + sequence, identical S11 replay; default and multi-EBI locally declined; PGW #94 relayed; withdrawn EBI7 silent both directions; EBI5 data retained both directions")
	// Cold SGW-C process loss after the first triggered 99, before the MME
	// has sent 100. Recovery must retain the PDN and isolate this exact EBI.
	again := do(pgw, s5, cbr)
	resumedCore := mustFTEID(t, mustBearerChildren(t, again), 2)
	resumedAccess := mmeModel.sgwAccessTunnel(t, 7)
	tagged(resumedAccess, resumedCore, remote.TEID, 0x20000007, true)
	interrupted := cmd.Clone()
	interrupted.Header.SequenceNumber += 2
	writePeerWire(t, raw, s11, interrupted)
	opened, _ := readPeerWire(t, raw)
	if opened.Header.MessageType != 99 || opened.Header.SequenceNumber != interrupted.Header.SequenceNumber {
		t.Fatal("no new triggered 99 before controlled process stop")
	}
	stopControl()
	rollback := func() error {
		return exec.Command(filepath.Join(bin, "sgw-c"), "-check-mme-delete-rollback", "-config", filepath.Join(dir, "sgw-c.yaml")).Run()
	}
	if rollback() == nil {
		t.Fatal("stopped candidate approved rollback with a pending bearer")
	}
	disabled := strings.Replace(cpConfig, "mme_dedicated_bearer_delete: true", "mme_dedicated_bearer_delete: false", 1)
	stopControl = start("sgw-c", disabled)
	ready()
	tagged(defaultAccess, model.createdSGWUserTunnel(t, 5), model.userTEID, 0x2005, true)
	tagged(resumedAccess, resumedCore, remote.TEID, 0x20000007, false)
	teardown := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: cp.TEID}, IEs: []gtpv2.IE{linked}}
	do(mme, s11, teardown)
	stopControl()
	stopControl = start("sgw-c", disabled)
	ready()
	stopControl()
	must(rollback())
	t.Log("SGW-C process stopped after a second EBI7 99 before 100: rollback blocked; warm startup with command opt-in OFF withheld exact EBI7 on Sxa, retained EBI5 traffic in both directions; ordinary full-PDN drain plus restart cleared stopped rollback check")

}
