package epc

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Exercise uplink through the real SGi UDPv6 socket (which checks the UDP
// checksum) and inspect the target eNodeB tunnel chosen for its reply.
func checkRelocatedIPv6UDP(t *testing.T, stage string, ue netip.Addr, localPort uint16, external, enb *net.UDPConn, sgw gtpv2.FTEID, downTEID uint32) {
	t.Helper()
	remote := external.LocalAddr().(*net.UDPAddr).AddrPort()
	tag := []byte("g1-ipv6-" + stage + "-up")
	packet := make([]byte, 48+len(tag))
	udp := packet[40:]
	packet[0], packet[6], packet[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(udp)))
	copy(packet[8:24], ue.AsSlice())
	copy(packet[24:40], remote.Addr().AsSlice())
	binary.BigEndian.PutUint16(udp[:2], localPort)
	binary.BigEndian.PutUint16(udp[2:4], remote.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], tag)

	// RFC 8200 section 8.1, IPv6 pseudo-header and one's complement checksum.
	pseudo := make([]byte, 40+len(udp)+len(udp)%2)
	copy(pseudo[:32], packet[8:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
	pseudo[39] = 17
	copy(pseudo[40:], udp)
	checksum := ipv4HeaderChecksum(pseudo)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	if err := sendGPDU(enb, netip.AddrPortFrom(sgw.UserAddress(), 2152), sgw.TEID, packet); err != nil {
		t.Fatal(err)
	}
	if err := receiveExternalUDP(external, ue, localPort, tag, time.Second); err != nil {
		t.Fatalf("%s IPv6 uplink: %v", stage, err)
	}

	down := []byte("g1-ipv6-" + stage + "-down")
	if _, err := external.WriteToUDPAddrPort(down, netip.AddrPortFrom(ue, localPort)); err != nil {
		t.Fatal(err)
	}
	if err := enb.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var frame [2048]byte
	n, _, err := enb.ReadFromUDPAddrPort(frame[:])
	if err != nil {
		t.Fatalf("%s IPv6 downlink: %v", stage, err)
	}
	header, inner, err := gtpu.Parse(frame[:n])
	if err != nil || header.MessageType != gtpu.MessageGPDU || header.TEID != downTEID {
		t.Fatalf("%s IPv6 downlink used the wrong access tunnel: %v", stage, err)
	}
	if len(inner) != 48+len(down) || inner[0]>>4 != 6 || inner[6] != 17 {
		t.Fatalf("%s downlink did not carry the expected UDPv6 datagram", stage)
	}
	src := netip.AddrFrom16([16]byte(inner[8:24]))
	dst := netip.AddrFrom16([16]byte(inner[24:40]))
	from := netip.AddrPortFrom(src, binary.BigEndian.Uint16(inner[40:42]))
	to := netip.AddrPortFrom(dst, binary.BigEndian.Uint16(inner[42:44]))
	if from != remote || to != netip.AddrPortFrom(ue, localPort) || !bytes.Equal(inner[48:], down) {
		t.Fatalf("%s unexpected SGi-to-UE endpoints or tagged payload", stage)
	}
}
