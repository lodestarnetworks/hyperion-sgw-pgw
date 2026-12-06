package gx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// Run in a disposable network namespace with CAP_NET_ADMIN and /dev/net/tun.
func TestPredefinedRulePortableGTPUPackets(t *testing.T) {
	if os.Getenv("LODESTAR_GX_GATE_WIRE_TEST") != "1" {
		t.Skip("set LODESTAR_GX_GATE_WIRE_TEST=1 in a disposable network namespace")
	}
	testPredefinedWire(t, observePortablePackets, "rules")
}

func observePortablePackets(t *testing.T, ctx context.Context, table *rules.Store, up, sgw netip.Addr) func(session.Session, bool) {
	return portablePackets(t, ctx, table, up, sgw, false)
}
func portablePackets(t *testing.T, ctx context.Context, table *rules.Store, up, sgw netip.Addr, rateProbe bool) func(session.Session, bool) {
	f, err := dataplane.Listen(dataplane.Config{S5: netip.AddrPortFrom(up, 2152), AllowedSGWPeers: []netip.Addr{sgw}, TunnelName: "gxgate0"}, table)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	go f.Serve(ctx)
	appIP := netip.MustParseAddr("198.18.167.1")
	ip := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s %v", args, output, err)
		}
	}
	ip("link", "set", "gxgate0", "up")
	ip("addr", "add", appIP.String()+"/32", "dev", "lo")
	t.Cleanup(func() { ip("addr", "del", appIP.String()+"/32", "dev", "lo") })
	ip("route", "add", "10.86.1.0/24", "dev", "gxgate0")
	app, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(appIP, 46001)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	remote, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(sgw, 2152)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { remote.Close() })
	seq := 0
	return func(s session.Session, open bool) {
		t.Helper()
		seq++
		ul := []byte(fmt.Sprintf("gx-uplink-%d", seq))
		dl := []byte(fmt.Sprintf("gx-downlink-%d", seq))
		wire, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: s.PGWUser.TEID}, udpTestPacket(s.UEIPv4, appIP, ul))
		if err != nil {
			t.Fatal(err)
		}
		_, present := table.FindByCPSEID(s.PFCPControlSEID)
		before := f.Counters()
		if _, err = remote.WriteToUDPAddrPort(wire, netip.AddrPortFrom(up, 2152)); err != nil {
			t.Fatal(err)
		}
		if _, err = app.WriteToUDPAddrPort(dl, netip.AddrPortFrom(s.UEIPv4, 46000)); err != nil {
			t.Fatal(err)
		}
		read := func(conn *net.UDPConn) []byte {
			t.Helper()
			wait := time.Second
			if !open {
				wait = 100 * time.Millisecond
			}
			conn.SetReadDeadline(time.Now().Add(wait))
			buf := make([]byte, 1500)
			n, _, err := conn.ReadFromUDPAddrPort(buf)
			if !open && !present && conn == remote && err == nil {
				h, _, parseErr := gtpu.Parse(buf[:n])
				if parseErr == nil && h.MessageType == gtpu.MessageErrorIndication {
					n, _, err = conn.ReadFromUDPAddrPort(buf)
				}
			}
			if !open {
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatalf("closed default bearer delivered %d bytes (err %v)", n, err)
				}
				return nil
			}
			if err != nil {
				t.Fatal(err)
			}
			return buf[:n]
		}
		uplink, downlink := read(app), read(remote)
		if open {
			h, payload, err := gtpu.Parse(downlink)
			if err != nil || h.TEID != s.SGWUser.TEID || !bytes.Equal(uplink, ul) || !bytes.HasSuffix(payload, dl) {
				t.Fatal("fresh bidirectional payload/TEID mismatch")
			}
		} else if !present {
			if f.Counters().UnknownTEIDs-before.UnknownTEIDs != 1 {
				t.Fatal("withdrawn uplink TEID still recognized")
			}
		} else if f.Counters().QERGateDrops-before.QERGateDrops != 2 {
			t.Fatalf("QER drop delta %d, want 2", f.Counters().QERGateDrops-before.QERGateDrops)
		}
		if open && rateProbe && (s.APNAMBRUplinkBPS == 128000 || s.APNAMBRUplinkBPS == 32000) {
			// The 64 kbps bearer meter permits both 300-byte IPv4 packets in its
			// 100 ms burst. A 32 kbps shared meter permits only the first.
			time.Sleep(150 * time.Millisecond)
			before := f.Counters().QERRateDrops
			data := bytes.Repeat([]byte{byte(seq)}, 272)
			wire, e := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: s.PGWUser.TEID}, udpTestPacket(s.UEIPv4, appIP, data))
			if e != nil {
				t.Fatal(e)
			}
			for i := 0; i < 2; i++ {
				if _, e := remote.WriteToUDPAddrPort(wire, netip.AddrPortFrom(up, 2152)); e != nil {
					t.Fatal(e)
				}
			}
			delivered := 0
			app.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			for i := 0; i < 2; i++ {
				buf := make([]byte, 512)
				n, _, e := app.ReadFromUDPAddrPort(buf)
				if e != nil {
					var netErr net.Error
					if errors.As(e, &netErr) && netErr.Timeout() {
						break
					}
					t.Fatal(e)
				}
				if !bytes.Equal(buf[:n], data) {
					t.Fatal("unexpected policing probe payload")
				}
				delivered++
			}
			want := 2
			if s.APNAMBRUplinkBPS == 32000 {
				want = 1
			}
			if delivered != want || f.Counters().QERRateDrops-before != uint64(2-want) {
				t.Fatalf("UL APN-AMBR %d, probes delivered %d want %d", s.APNAMBRUplinkBPS, delivered, want)
			}
			t.Logf("APNAMBR_GTPU shared_ul_bps=%d bearer_ul_bps=64000 delivered=%d of 2", s.APNAMBRUplinkBPS, delivered)
		}
		t.Logf("PREDEFINED_GTPU open=%v fresh=%d bidirectional_gate_drops=%d", open, seq, f.Counters().QERGateDrops-before.QERGateDrops)
	}
}

func TestAPNAMBRPortableGTPUPackets(t *testing.T) {
	if os.Getenv("LODESTAR_GX_GATE_WIRE_TEST") != "1" {
		t.Skip("requires isolated TUN")
	}
	testPredefinedWire(t, func(t *testing.T, ctx context.Context, table *rules.Store, up, sgw netip.Addr) func(session.Session, bool) {
		return portablePackets(t, ctx, table, up, sgw, true)
	}, "rate")
}

func TestSessionReleasePortableGTPUPackets(t *testing.T) {
	if os.Getenv("LODESTAR_GX_GATE_WIRE_TEST") != "1" {
		t.Skip("requires isolated TUN")
	}
	testPredefinedWire(t, observePortablePackets, "release")
}

func udpTestPacket(src, dst netip.Addr, data []byte) []byte {
	out := make([]byte, 28+len(data))
	out[0] = 0x45
	out[8] = 64
	out[9] = 17
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[12:16], src.AsSlice())
	copy(out[16:20], dst.AsSlice())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(out[i : i+2]))
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(out[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(out[20:22], 46000)
	binary.BigEndian.PutUint16(out[22:24], 46001)
	binary.BigEndian.PutUint16(out[24:26], uint16(len(data)+8))
	copy(out[28:], data)
	return out
}
