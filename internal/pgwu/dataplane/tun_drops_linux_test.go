//go:build linux

package dataplane

import (
	"encoding/binary"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestDecodeOwnedTUNDrops(t *testing.T) {
	const index = 17
	const name = "sgi0"
	const rx, tx = uint64(1<<33 + 17), uint64(1<<34 + 91)
	stats := make([]byte, 24*8)
	binary.NativeEndian.PutUint64(stats[48:], rx)
	binary.NativeEndian.PutUint64(stats[56:], tx)
	binary.NativeEndian.PutUint64(stats[15*8:], 87) // rx_missed_errors is distinct.
	message := func(kind uint16, data []byte) netlink.Message {
		t.Helper()
		attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
			{Type: unix.IFLA_IFNAME, Data: []byte(name + "\x00")}, {Type: kind, Data: data},
		})
		if err != nil {
			t.Fatal(err)
		}
		info := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(info[4:8], index)
		return netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK}, Data: append(info, attrs...)}
	}
	valid := message(unix.IFLA_STATS64, stats)
	gotRX, gotTX, err := decodeTUNDrops(valid, index, name)
	if err != nil || rx != gotRX || tx != gotTX {
		t.Fatalf("rx=%d tx=%d err=%v", gotRX, gotTX, err)
	}
	for _, tc := range []struct {
		label string
		m     netlink.Message
		index uint32
		name  string
	}{
		{"mismatched-index", valid, index + 1, name},
		{"other-interface", valid, index, "other"},
		{"missing-name", valid, index, ""},
		{"truncated-stats", message(unix.IFLA_STATS64, stats[:63]), index, name},
		{"only-32-bit-stats", message(unix.IFLA_STATS, stats), index, name},
		{"truncated-header", netlink.Message{Header: valid.Header, Data: valid.Data[:7]}, index, name},
		{"unexpected-message", netlink.Message{Data: valid.Data}, index, name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if _, _, err := decodeTUNDrops(tc.m, tc.index, tc.name); err == nil {
				t.Fatal("accepted unrelated or missing statistics")
			}
		})
	}
}
