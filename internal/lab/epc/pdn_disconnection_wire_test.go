package epc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 23.401 §5.10.3 steps 2–6 are common to an MME decision and a UE request.
// The external fixture provides native gateway/Gx processes, a synthetic AF,
// an isolated namespace and a single test subscriber on two established PDNs.
func TestExternalLinkedPDNDisconnection(t *testing.T) {
	helper := os.Getenv("LSN_DISCONNECT_AF")
	if helper == "" {
		t.Skip("requires isolated external two-PDN gateway/Rx fixture")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	priorEncoding := gtpv2.CurrentARPEncoding()
	gtpv2.SetARPEncoding(gtpv2.ARPEncoding3GPP)
	t.Cleanup(func() { gtpv2.SetARPEncoding(priorEncoding) })
	ap := netip.MustParseAddrPort
	cfg := Config{MMEControl: ap("10.200.10.2:2123"), SGWS11: ap("10.200.10.1:2123"), ENBUser: ap("10.200.40.2:2152"), IMSI: os.Getenv("LSN_TEST_SUBSCRIBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	radio, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(cfg.ENBUser))
	must(err)
	defer radio.Close()
	var s11Control atomic.Uint32
	type bearer struct {
		up   gtpv2.FTEID
		down uint32
	}
	created := make(chan bearer, 1)
	ep, err := gt.Listen(cfg.MMEControl, func(ctx context.Context, peer netip.AddrPort, msg gtpv2.Message) (*gtpv2.Message, error) {
		if msg.Header.MessageType != gtpv2.MessageCreateBearerRequest || msg.Header.TEID != 0x5100 || peer != cfg.SGWS11 {
			return nil, errors.New("unexpected network bearer request")
		}
		ies, err := bearerChildren(msg)
		if err != nil {
			return nil, err
		}
		qos, ok := gtpv2.FindIE(ies, gtpv2.IEBearerQoS, 0)
		if !ok {
			return nil, errors.New("missing QoS")
		}
		grant, err := qos.BearerQoSDetails()
		if err != nil || grant.QCI != 1 {
			return nil, errors.New("expected dedicated QCI1 from Rx")
		}
		reqEBI, _ := gtpv2.FindIE(ies, gtpv2.IEEBI, 0)
		requested, err := reqEBI.EBIOrZero()
		if err != nil || requested != 0 {
			return nil, errors.New("expected unassigned EBI")
		}
		linked, _ := msg.Find(gtpv2.IEEBI, 0)
		lbi, err := linked.EBI()
		if err != nil || lbi != 6 {
			return nil, errors.New("unexpected IMS linked EBI")
		}
		up, err := findFTEID(ies, 0)
		if err != nil || up.InterfaceType != gtpv2.InterfaceS1USGWGTPU {
			return nil, errors.New("missing S1-U SGW F-TEID")
		}
		// The two default bearers own EBIs 5 and 6. For this single CBR, this MME allocates EBI 7.
		ebi, _ := gtpv2.NewEBIIE(7, 0)
		enb, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1UENodeBGTPU, 0x6207, cfg.ENBUser.Addr()))
		confirm, _ := gtpv2.NewFTEIDIE(1, up)
		cause := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, cause, enb, confirm)
		created <- bearer{up, 0x6207}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, TEID: s11Control.Load(), MessageType: gtpv2.MessageCreateBearerResponse}, IEs: []gtpv2.IE{cause, group}}, nil
	}, gt.DefaultConfig())
	must(err)
	done := make(chan struct{})
	go func() { defer close(done); _ = ep.Serve(ctx) }()
	defer func() { ep.Close(); <-done }()
	do := func(msg gtpv2.Message) gtpv2.Message {
		t.Helper()
		response, err := ep.Do(ctx, cfg.SGWS11, msg)
		must(err)
		cause, ok := response.Find(gtpv2.IECause, 0)
		if !ok {
			t.Fatal("missing S11 response cause")
		}
		code, err := cause.Cause()
		must(err)
		if code.Value != gtpv2.CauseRequestAccepted || response.Header.TEID != 0x5100 {
			t.Fatalf("S11 type %d response type %d cause %d or wrong destination TEID", msg.Header.MessageType, response.Header.MessageType, code.Value)
		}
		return response
	}
	var control uint32
	connect := func(apn string, ebi, qci, family uint8, down uint32) (bearer, netip.Addr, netip.Addr) {
		t.Helper()
		req, err := createPDNRequest(cfg, 0x5100, control, apn, ebi, qci)
		must(err)
		pdn, err := gtpv2.NewPDNTypeIE(0, family)
		must(err)
		req.Upsert(pdn)
		if family == gtpv2.PDNTypeIPv4v6 {
			req.Upsert(gtpv2.IE{Type: gtpv2.IEIndication, Value: []byte{0x80}})
		}
		req.Upsert(gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}})
		req.Upsert(gtpv2.IE{Type: gtpv2.IEServingNetwork, Value: []byte{0x00, 0xf1, 0x10}})
		grant := do(req)
		cp, err := findFTEID(grant.IEs, 0)
		must(err)
		if control != 0 && control != cp.TEID {
			t.Fatal("separate S11 contexts for one test UE")
		}
		control = cp.TEID
		s11Control.Store(control)
		ies, err := bearerChildren(grant)
		must(err)
		user, err := findFTEID(ies, 0)
		must(err)
		paa, ok := grant.Find(gtpv2.IEPAA, 0)
		if !ok {
			t.Fatal("missing PAA")
		}
		v4, prefix, err := gtpv2.ParsePAA(paa)
		must(err)
		if prefix.Bits() != 64 || v4.IsValid() != (family == gtpv2.PDNTypeIPv4v6) {
			t.Fatal("unexpected assigned PAA family")
		}
		ue := prefix.Masked().Addr().As16()
		ue[14], ue[15] = 0x55, 0x01
		mod, err := modifyPDNRequest(cfg, control, down, ebi)
		must(err)
		do(mod)
		return bearer{user, down}, netip.AddrFrom16(ue), v4
	}
	internet, inet6, inet4 := connect("internet", 5, 9, gtpv2.PDNTypeIPv4v6, 0x6105)
	ims, ims6, _ := connect("ims", 6, 5, gtpv2.PDNTypeIPv6, 0x6106)
	listen := func(addr string) *net.UDPConn {
		t.Helper()
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap(addr)))
		must(err)
		t.Cleanup(func() { c.Close() })
		return c
	}
	inetEndpoint := listen("[fd70:1::1]:41002")
	inet4Endpoint := listen("10.200.80.1:41002")
	imsEndpoint := listen("[fd70:2::33]:41002")
	mediaEndpoint := listen("[fd70:2::33]:41001")
	traffic := func(tag string, ue netip.Addr, b bearer, endpoint *net.UDPConn) {
		t.Helper()
		checkRelocatedIPv6UDP(t, tag, ue, 50004, endpoint, radio, b.up, b.down)
	}
	internet4 := func(tag string) {
		t.Helper()
		ext := inet4Endpoint.LocalAddr().(*net.UDPAddr).AddrPort()
		payload := []byte(tag)
		p, err := buildIPv4UDP(inet4, ext.Addr(), 50004, ext.Port(), payload)
		must(err)
		must(sendGPDU(radio, netip.AddrPortFrom(internet.up.UserAddress(), 2152), internet.up.TEID, p))
		must(receiveExternalUDP(inet4Endpoint, inet4, 50004, payload, time.Second))
		_, err = inet4Endpoint.WriteToUDPAddrPort(payload, netip.AddrPortFrom(inet4, 50004))
		must(err)
		must(receiveServiceDownlink(radio, internet.down, ext.Addr(), inet4, ext.Port(), 50004, payload, time.Second))
	}
	traffic("internet-before", inet6, internet, inetEndpoint)
	internet4("internet-v4-before")
	traffic("ims-default-before", ims6, ims, imsEndpoint)
	af := exec.CommandContext(ctx, "python3", helper, ims6.String())
	in, err := af.StdinPipe()
	must(err)
	out, err := af.StdoutPipe()
	must(err)
	af.Stderr = os.Stderr
	must(af.Start())
	defer func() { in.Close(); _ = af.Wait() }()
	ready := bufio.NewScanner(out)
	if !ready.Scan() || ready.Text() != "ALLOCATION_ACCEPTED" {
		t.Fatal("expected a successful real Rx AAR/AAA")
	}
	var voice bearer
	select {
	case voice = <-created:
	case <-ctx.Done():
		t.Fatal("missing native CBR for dedicated bearer")
	}
	traffic("ims-dedicated-before", ims6, voice, mediaEndpoint)
	del := func(ebi uint8) {
		linked, err := gtpv2.NewEBIIE(ebi, 0)
		must(err)
		// TS 29.274 Table 7.2.9.1-1. OI requests the S5 leg, while SI remains
		// clear. An MME with this synthetic ECGI and a changed timezone supplies both.
		location := gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x10, 0x00, 0xf1, 0x10, 0x01, 0x23, 0x45, 0x67}}
		zone := gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 0}}
		do(gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: control}, IEs: []gtpv2.IE{linked, {Type: gtpv2.IEIndication, Value: []byte{8}}, location, zone}})
	}
	del(6)
	traffic("internet-after", inet6, internet, inetEndpoint)
	internet4("internet-v4-after")
	// Real SGi downlink writes into the former IMS prefix must no longer
	// reach the released default or dedicated S1-U bearer.
	for _, endpoint := range []*net.UDPConn{imsEndpoint, mediaEndpoint} {
		_, err = endpoint.WriteToUDPAddrPort([]byte("retired-ims"), netip.AddrPortFrom(ims6, 50004))
		must(err)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	must(radio.SetReadDeadline(deadline))
	var packet [2048]byte
	for {
		n, _, err := radio.ReadFromUDP(packet[:])
		if err != nil {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatal(err)
			}
			break
		}
		if bytes.Contains(packet[:n], []byte("retired-ims")) {
			t.Fatal("retired IMS packet reached the radio")
		}
	}
	t.Log("linked IMS default and dedicated QCI1 withdrawn with one S11 DSR; pre/post tagged dual-stack internet survives on its original access tunnel")
	_, err = in.Write([]byte("check\n"))
	must(err)
	if !ready.Scan() || ready.Text() != "ONLY_INTERNET_REMAINS" {
		t.Fatal("gateway/Gx readback did not isolate the requested PDN")
	}
	del(5) // fixture cleanup, not a claim about NAS last-PDN procedures
}
