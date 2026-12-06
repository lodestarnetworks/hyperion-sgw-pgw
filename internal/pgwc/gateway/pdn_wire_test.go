package gateway

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pgwu "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Exercise real S5 and PFCP UDP endpoints. The same subscriber holds the
// internet and IMS sessions simultaneously and receives separate PCO and /64s.
func TestInternetIMSDualStackWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cpIP, upIP := netip.MustParseAddr("127.103.81.1"), netip.MustParseAddr("127.103.81.2")
	sgwIP := netip.MustParseAddr("127.103.81.3")
	table := rules.NewStoreWithLimit(10)
	pf := pfcptransport.DefaultConfig()
	up, err := pgwu.New(pgwu.Config{Listen: netip.AddrPortFrom(upIP, 0), Advertise: upIP, UserIP: upIP, AllowedCP: []netip.Addr{cpIP}, Transport: pf}, table)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() { _ = up.Serve(ctx) }()
	client, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(cpIP, 0), Advertise: cpIP, Remote: up.LocalAddr(), StartedAt: time.Now().Add(-time.Second), Transport: pf})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	if err := client.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	profiles := []APNProfile{
		{APN: "internet", DNSIPv6: []netip.Addr{netip.MustParseAddr("2001:db8:ff::53")}},
		{APN: "ims", DNSIPv6: []netip.Addr{netip.MustParseAddr("fd11:100:ff::53")}, PCSCFIPv6: []netip.Addr{netip.MustParseAddr("fd11:100:ff::7")}, PCSCFIPv4: []netip.Addr{netip.MustParseAddr("10.77.6.3")}},
	}
	ip4 := []string{"10.201.1.0/24", "10.201.2.0/24"}
	ip6 := []string{"2001:db8:201::/56", "fd11:201:2::/56"}
	for i := range profiles {
		p := &profiles[i]
		v4 := netip.MustParsePrefix(ip4[i])
		p.Pool, err = ipam.New(v4, v4.Addr().Next(), 10)
		if err != nil {
			t.Fatal(err)
		}
		p.PrefixPool, err = ipam.NewPrefixPool(netip.MustParsePrefix(ip6[i]), 10)
		if err != nil {
			t.Fatal(err)
		}
		p.DNSIPv4 = []netip.Addr{netip.MustParseAddr("10.250.70.1"), netip.MustParseAddr("10.250.70.2")}
		p.IPv4LinkMTU = 1400
		p.APNAMBRUplinkBPS = 100_000_000
		p.APNAMBRDownlinkBPS = 100_000_000
	}
	gt := gtptransport.DefaultConfig()
	store := session.NewStoreWithLimit(10)
	g, err := New(Config{S5Listen: netip.AddrPortFrom(cpIP, 0), S5Advertise: cpIP, PGWUUserIP: upIP, AllowedSGW: []netip.Addr{sgwIP}, APNProfiles: profiles, ProcedureTimeout: time.Second, SubscriberSalt: []byte("test-only"), Transport: gt}, store, nil, client)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	go func() { _ = g.Serve(ctx) }()
	peer, err := gtptransport.Listen(netip.AddrPortFrom(sgwIP, 0), nil, gt)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	go func() { _ = peer.Serve(ctx) }()
	type address struct {
		v4      netip.Addr
		v6      netip.Prefix
		control uint32
		ebi     uint8
	}
	var established []address
	for i, profile := range profiles {
		ebi := uint8(5 + i)
		r := makeCreateRequestForAPN(t, sgwIP, profile.APN, ebi, uint32(10+i), uint32(20+i))
		if profile.APN == "ims" {
			bearer, _ := r.Find(gtpv2.IEBearerContext, 0)
			children, _ := bearer.Children()
			qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 5, 2, 64_000, 64_000, 0, 0)
			bearer, _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, gtpv2.UpsertIE(children, qos)...)
			r.IEs = gtpv2.UpsertIE(r.IEs, bearer)
		}
		family, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4v6)
		r.IEs = gtpv2.UpsertIE(r.IEs, family)
		r.IEs = append(r.IEs, gtpv2.IE{Type: gtpv2.IEPAA, Value: append([]byte{3}, make([]byte, 21)...)}, gtpv2.IE{Type: indicationIE, Value: []byte{0x80}})
		want := gtpv2.PCO{Extension: true, Containers: []gtpv2.PCOContainer{{ID: gtpv2.PCOContainerDNSServerIPv6}, {ID: gtpv2.PCOContainerDNSServerIPv4}, {ID: gtpv2.PCOContainerPCSCFIPv6}, {ID: gtpv2.PCOContainerPCSCFIPv4}, {ID: gtpv2.PCOContainerIPv4LinkMTU}}}
		enc := gtpv2.NewPCOIE
		pcotype := gtpv2.IEPCO
		if i == 1 {
			enc = gtpv2.NewEPCOIE
			pcotype = gtpv2.IEEPCO
		}
		pco, err := enc(0, want)
		if err != nil {
			t.Fatal(err)
		}
		r.IEs = gtpv2.UpsertIE(r.IEs, pco)
		rsp, err := peer.Do(ctx, g.S5Addr(), r)
		if err != nil || responseCause(t, rsp) != 16 {
			t.Fatalf("%s create: %v, %#v", profile.APN, err, rsp)
		}
		paa, _ := rsp.Find(gtpv2.IEPAA, 0)
		v4, v6, err := gtpv2.ParsePAA(paa)
		if err != nil || !profile.Pool.Prefix().Contains(v4) || !profile.PrefixPool.Prefix().Contains(v6.Addr()) || v6 == v6.Masked() {
			t.Fatalf("%s PAA %s %v %v", profile.APN, v4, v6, err)
		}
		info, _ := rsp.Find(pcotype, 0)
		answer, err := info.PCO()
		if err != nil {
			t.Fatal(err)
		}
		values := map[uint16][][]byte{}
		for _, c := range answer.Containers {
			values[c.ID] = append(values[c.ID], c.Contents)
		}
		check := func(id uint16, expected []netip.Addr) {
			if len(values[id]) != len(expected) {
				t.Fatalf("%s PCO %d count %d want %d", profile.APN, id, len(values[id]), len(expected))
			}
			for j, a := range expected {
				if !bytes.Equal(values[id][j], a.AsSlice()) {
					t.Fatalf("%s PCO %d[%d] mismatch", profile.APN, id, j)
				}
			}
		}
		check(gtpv2.PCOContainerDNSServerIPv4, profile.DNSIPv4)
		check(gtpv2.PCOContainerDNSServerIPv6, profile.DNSIPv6)
		check(gtpv2.PCOContainerPCSCFIPv4, profile.PCSCFIPv4)
		check(gtpv2.PCOContainerPCSCFIPv6, profile.PCSCFIPv6)
		if x := values[gtpv2.PCOContainerIPv4LinkMTU]; len(x) != 1 || !bytes.Equal(x[0], []byte{5, 120}) {
			t.Fatalf("bad MTU %v", x)
		}
		control, _ := rsp.Find(gtpv2.IEFTEID, 1)
		fteid, _ := control.FTEID()
		owned, ok := table.LookupDownlink(v6.Addr().Next())
		if !ok || owned.UEIPv4 != v4 || owned.UEIPv6Prefix != v6.Masked() {
			t.Fatalf("%s PGW-U lookup %+v", profile.APN, owned)
		}
		if matched, ok := table.LookupDownlink(v4); !ok || matched.UPSEID != owned.UPSEID {
			t.Fatal("IPv4 and privacy address mapped to different PGW-U sessions")
		}
		record, ok := store.FindByUEAddress(v6.Addr().Next())
		if !ok || record.APN != profile.APN || (i == 1 && record.QCI != 5) {
			t.Fatalf("PGW-C ownership/QCI %+v", record)
		}
		established = append(established, address{v4, v6, fteid.TEID, ebi})
	}
	if store.Count() != 2 {
		t.Fatalf("concurrent PGW-C count %d", store.Count())
	}
	for _, a := range established {
		ebi, _ := gtpv2.NewEBIIE(a.ebi, 0)
		r := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageDeleteSessionRequest, HasTEID: true, TEID: a.control}, IEs: []gtpv2.IE{ebi}}
		rsp, err := peer.Do(ctx, g.S5Addr(), r)
		if err != nil || responseCause(t, rsp) != 16 {
			t.Fatalf("delete: %v", err)
		}
		if _, ok := table.LookupDownlink(a.v6.Addr()); ok {
			t.Fatalf("stale IPv6 downlink %s", a.v6)
		}
		if _, ok := table.LookupDownlink(a.v4); ok {
			t.Fatalf("stale IPv4 downlink %s", a.v4)
		}
	}
	if store.Count() != 0 {
		t.Fatal("PGW-C retained deleted sessions")
	}
}
