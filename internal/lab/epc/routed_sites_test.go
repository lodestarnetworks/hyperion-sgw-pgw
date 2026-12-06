package epc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type siteTunnel struct {
	up   gtpv2.FTEID
	down uint32
	ue   netip.Addr
}

// TestRoutedSiteRadio is the MME/radio peer for the gated two-site rehearsal.
// The driver in testdata/routed_s5 starts it once inside each isolated site.
func TestRoutedSiteRadio(t *testing.T) {
	site := os.Getenv("LSN_ROUTED_S5_RADIO")
	if site != "1" && site != "2" {
		t.Skip("requires private routed-site fixture")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	siteAddr := func(part string) netip.AddrPort { return netip.MustParseAddrPort("10.21" + site + "." + part) }
	cfg := Config{MMEControl: siteAddr("1.2:2123"), SGWS11: siteAddr("1.1:2123"), ENBUser: siteAddr("4.2:2152"), IMSI: "00101000000000" + site}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	// The two independently addressed MMEs intentionally use the same control
	// TEID and radio TEIDs. The site and the selected bearer must both match.
	const mmeTEID = 0x5101
	var control atomic.Uint32
	var mu sync.Mutex
	bearers := make(map[uint8]siteTunnel)
	var activated, removed int
	internetQCI := uint8(8)
	if os.Getenv("LSN_ROUTED_KERNEL") == "1" {
		internetQCI = 1
	}
	sendRadio := func(_ context.Context, peer netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		if peer != cfg.SGWS11 {
			return nil, fmt.Errorf("unexpected SGW endpoint")
		}
		if m.Header.MessageType == gtpv2.MessageEchoRequest {
			return &gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: 2}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(12)}}, nil
		}
		if !m.Header.HasTEID || m.Header.TEID != mmeTEID {
			return nil, fmt.Errorf("wrong S11 tunnel")
		}
		mu.Lock()
		defer mu.Unlock()
		c := gtpv2.NewCauseIE(16, 0)
		var ebi uint8
		var ies []gtpv2.IE
		switch m.Header.MessageType {
		case gtpv2.MessageCreateBearerRequest:
			linked, ok := m.Find(gtpv2.IEEBI, 0)
			d, e := linked.EBI()
			if !ok || e != nil || d != 5 && d != 6 {
				return nil, fmt.Errorf("bad linked EBI")
			}
			base, ok := bearers[d]
			if !ok {
				return nil, fmt.Errorf("missing site default")
			}
			children, e := bearerChildren(m)
			if e != nil {
				return nil, e
			}
			qi, _ := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
			q, e := qi.BearerQoSDetails()
			if e != nil || d == 6 && q.QCI != 1 || d == 5 && q.QCI != internetQCI {
				return nil, fmt.Errorf("wrong APN QoS")
			}
			up, e := findFTEID(children, 0)
			if e != nil {
				return nil, e
			}
			ebi = d + 2
			if _, ok := bearers[ebi]; ok {
				return nil, fmt.Errorf("duplicate radio activation")
			}
			down := uint32(0x5500) + uint32(ebi)
			bearers[ebi] = siteTunnel{up, down, base.ue}
			enb, e := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1UENodeBGTPU, down, cfg.ENBUser.Addr()))
			if e != nil {
				return nil, e
			}
			sgw, e := gtpv2.NewFTEIDIE(1, up)
			if e != nil {
				return nil, e
			}
			ies = []gtpv2.IE{enb, sgw}
			activated++
		case gtpv2.MessageDeleteBearerRequest:
			id, ok := m.Find(gtpv2.IEEBI, 1)
			var e error
			ebi, e = id.EBI()
			if !ok || e != nil || ebi != 7 && ebi != 8 {
				return nil, fmt.Errorf("bad dedicated release")
			}
			if _, ok := bearers[ebi]; !ok {
				return nil, fmt.Errorf("release went to wrong site")
			}
			delete(bearers, ebi)
			removed++
		default:
			return nil, fmt.Errorf("unexpected S11 message %d", m.Header.MessageType)
		}
		id, _ := gtpv2.NewEBIIE(ebi, 0)
		gr, e := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, append([]gtpv2.IE{id, c}, ies...)...)
		if e != nil {
			return nil, e
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: control.Load(), MessageType: m.Header.MessageType + 1}, IEs: []gtpv2.IE{c, gr}}, nil
	}
	mme, e := gt.Listen(cfg.MMEControl, sendRadio, gt.DefaultConfig())
	must(e)
	defer mme.Close()
	go mme.Serve(ctx)
	radio, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(cfg.ENBUser))
	must(e)
	defer radio.Close()
	do := func(m gtpv2.Message) gtpv2.Message {
		t.Helper()
		r, e := mme.Do(ctx, cfg.SGWS11, m)
		must(e)
		must(accepted(r))
		return r
	}
	defaults := map[string]string{}
	for index, apn := range []string{"internet", "ims"} {
		d := uint8(5 + index)
		qci := []uint8{9, 5}[index]
		m, e := createPDNRequest(cfg, mmeTEID, control.Load(), apn, d, qci)
		must(e)
		family, e := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
		must(e)
		m.Upsert(family)
		m.Upsert(gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}})
		m.Upsert(gtpv2.IE{Type: gtpv2.IEServingNetwork, Value: []byte{0, 0xf1, 0x10}})
		// Site 1 offers optional Annex F piggybacking. Both MMEs also
		// offer location-change reporting (CRSI) for their IMS PDN.
		flags := make([]byte, 10)
		if site == "1" {
			flags[1] = 0x08
		}
		if apn == "ims" {
			flags[1] |= 0x10
		}
		if flags[1] != 0 {
			m.Upsert(gtpv2.IE{Type: gtpv2.IEIndication, Value: flags})
		}
		resp := do(m)
		if resp.Header.Piggybacked {
			t.Fatal("unexpected combined S11 Create Session Response")
		}
		cp, e := findFTEID(resp.IEs, 0)
		must(e)
		if control.Load() != 0 && control.Load() != cp.TEID {
			t.Fatal("S11 PDNs did not share their site owner")
		}
		control.Store(cp.TEID)
		ies, e := bearerChildren(resp)
		must(e)
		up, e := findFTEID(ies, 0)
		must(e)
		pi, _ := resp.Find(gtpv2.IEPAA, 0)
		address, _, e := gtpv2.ParsePAA(pi)
		must(e)
		down := uint32(0x5500) + uint32(d)
		modify, e := modifyPDNRequest(cfg, cp.TEID, down, d)
		must(e)
		do(modify)
		mu.Lock()
		bearers[d] = siteTunnel{up, down, address}
		mu.Unlock()
		defaults[apn] = address.String()
	}
	encoded, e := json.Marshal(defaults)
	must(e)
	fmt.Printf("RADIO_READY %s\n", encoded)
	scan := bufio.NewScanner(os.Stdin)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) == 0 {
			t.Fatal("empty fixture operation")
		}
		switch f[0] {
		case "PROBE":
			if len(f) != 4 {
				t.Fatal("invalid probe request")
			}
			b, e := strconv.ParseUint(f[1], 10, 8)
			must(e)
			port, e := strconv.ParseUint(f[2], 10, 16)
			must(e)
			mu.Lock()
			bearer, ok := bearers[uint8(b)]
			mu.Unlock()
			if !ok {
				t.Fatal("expected site bearer absent")
			}
			service := netip.MustParseAddr("10.213.8.1")
			tag := []byte("site" + site + "-" + f[3])
			raw, e := buildIPv4UDP(bearer.ue, service, 50004, uint16(port), tag)
			must(e)
			must(sendGPDU(radio, netip.AddrPortFrom(bearer.up.UserAddress(), 2152), bearer.up.TEID, raw))
			must(receiveServiceDownlink(radio, bearer.down, service, bearer.ue, uint16(port), 50004, tag, 3*time.Second))
		case "RELEASE":
			id, e := strconv.ParseUint(f[1], 10, 8)
			must(e)
			linked, _ := gtpv2.NewEBIIE(uint8(id), 0)
			do(gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: control.Load(), MessageType: gtpv2.MessageDeleteSessionRequest}, IEs: []gtpv2.IE{linked, {Type: gtpv2.IEIndication, Value: []byte{0x08}}}})
			mu.Lock()
			delete(bearers, uint8(id))
			mu.Unlock()
		case "DONE":
			mu.Lock()
			defer mu.Unlock()
			if len(bearers) != 0 || activated != 2 || removed != 2 {
				t.Fatalf("site completion active=%d activated=%d deleted=%d", len(bearers), activated, removed)
			}
			fmt.Println("RADIO_DONE")
			return
		default:
			t.Fatal("unknown fixture operation")
		}
		fmt.Println("RADIO_OK")
	}
	t.Fatal("fixture ended before both PDNs were released")
}
