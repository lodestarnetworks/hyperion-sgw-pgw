package dataplane

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestSGIMulticastRouterSolicitationDropReason(t *testing.T) {
	valid := func(src, dst netip.Addr, typ, code, hop byte, options []byte) []byte {
		body := make([]byte, 8, 8+len(options))
		body[0], body[1], body[5] = typ, code, 0x13 // RFC 4861 §6.1.1 ignores the reserved field.
		body = append(body, options...)
		binary.BigEndian.PutUint16(body[2:], icmp6Checksum(src, dst, body))
		return v6packet(src, dst, 58, hop, body)
	}
	packet := func(options []byte) []byte { return valid(handsetLocal, allRouters, 133, 0, 255, options) }
	lla := []byte{1, 1, 2, 3, 4, 5, 6, 7}
	unknown := []byte{250, 1, 0, 0, 0, 0, 0, 0}
	invalidChecksum := packet(nil)
	invalidChecksum[42] ^= 1
	short := packet(nil)[:47]
	binary.BigEndian.PutUint16(short[4:], 7)
	padded := append(packet(nil), 0)
	extension := func(next byte) []byte {
		original := packet(nil)
		ext := []byte{58, 0, 0, 0, 0, 0, 0, 0}
		return v6packet(handsetLocal, allRouters, next, 255, append(ext, original[40:]...))
	}
	for _, tc := range []struct {
		name         string
		p            []byte
		solicitation bool
	}{
		{"link-local", packet(nil), true},
		{"unspecified", valid(netip.IPv6Unspecified(), allRouters, 133, 0, 255, nil), true},
		{"assigned-unicast", valid(netip.MustParseAddr("2001:db8::1"), allRouters, 133, 0, 255, lla), true},
		{"ignored-option", packet(unknown), true},
		{"destination-options", extension(60), true},
		{"hop-limit", valid(handsetLocal, allRouters, 133, 0, 254, nil), false},
		{"code", valid(handsetLocal, allRouters, 133, 1, 255, nil), false},
		{"wrong-multicast-group", valid(handsetLocal, allNodes, 133, 0, 255, nil), false},
		{"other-nd-type", valid(handsetLocal, allRouters, 134, 0, 255, nil), false},
		{"multicast-source", valid(allNodes, allRouters, 133, 0, 255, nil), false},
		{"loopback-source", valid(netip.IPv6Loopback(), allRouters, 133, 0, 255, nil), false},
		{"unspecified-with-source-link-address", valid(netip.IPv6Unspecified(), allRouters, 133, 0, 255, lla), false},
		{"zero-option-size", packet([]byte{1, 0, 0, 0, 0, 0, 0, 0}), false},
		{"truncated-option", packet([]byte{250, 1}), false},
		{"checksum", invalidChecksum, false},
		{"short-message", short, false},
		{"trailing-padding", padded, false},
		{"fragment-header", extension(44), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &Forwarder{rules: rules.NewStore(), policy: newPolicyEngine(time.Second), sendGTP: func([]byte, netip.AddrPort, pfcp.TransportMark) error {
				t.Fatal("link-local control packet forwarded")
				return nil
			}}
			f.handleTunnel(tc.p)
			want := uint64(0)
			if tc.solicitation {
				want = 1
			}
			c := f.Counters()
			if c.SGIRouterSolicitations != want || c.MalformedIP != 1-want || c.DroppedPackets != 1 || c.DownlinkTXPackets != 0 || c.UnknownUEAddresses != 0 {
				t.Errorf("RS=%d malformed=%d drops=%d TX=%d unknown-UE=%d", c.SGIRouterSolicitations, c.MalformedIP, c.DroppedPackets, c.DownlinkTXPackets, c.UnknownUEAddresses)
			}
		})
	}
}
