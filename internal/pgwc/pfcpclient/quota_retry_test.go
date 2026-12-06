package pfcpclient

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestLostQuotaResponseSendsOneModification(t *testing.T) {
	bind := netip.MustParseAddrPort("127.0.0.1:0")
	worker, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	cfg := transport.DefaultConfig()
	cfg.RetransmitTimeout = 15 * time.Millisecond
	cfg.MaxRetransmits = 3
	c, err := New(Config{Listen: bind, Advertise: bind.Addr(), Remote: worker.LocalAddr().(*net.UDPAddr).AddrPort(), Transport: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.association = &Association{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = c.UpdateQuotas(ctx, &Session{CPSEID: 1, UPSEID: 2}, []Quota{{URRID: 7, HasVolume: true, HasTotal: true, VolumeTotal: 100}})
	if err == nil {
		t.Fatal("accepted a grant without a response")
	}
	var data [4096]byte
	worker.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	n, _, err := worker.ReadFromUDP(data[:])
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pfcp.ParseMessage(data[:n])
	if err != nil || packet.Header.SEID != 2 || len(pfcp.FindAllIEs(packet.IEs, pfcp.IEUpdateURR)) != 1 {
		t.Fatalf("unexpected Update URR: %v", err)
	}
	if _, _, err := worker.ReadFromUDP(data[:]); err == nil || c.TransportCounters().Retransmitted != 0 {
		t.Fatal("retransmitted a possibly spent grant")
	}
}
