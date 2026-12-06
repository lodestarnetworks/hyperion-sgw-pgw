//go:build linux

package dataplane

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TUNDrops reads the link-wide kernel counters once for all queues. The actual
// attached queue fd identifies the link even if an operator renames it. This
// method is called only when collecting management telemetry.
func (f *Forwarder) TUNDrops() (rx, tx uint64, err error) {
	t, ok := f.tun.(*tunDevice)
	if !ok || t.index == 0 {
		return 0, 0, errors.New("PGW-U: no attached TUN index")
	}
	route, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return 0, 0, err
	}
	defer route.Close()
	if err := route.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return 0, 0, err
	}
	info := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(info[4:8], t.index)
	messages, err := route.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request}, Data: info,
	})
	if err != nil {
		return 0, 0, err
	}
	if len(messages) != 1 {
		return 0, 0, errors.New("PGW-U: expected one TUN link")
	}
	sock, err := route.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	fd, err := t.file.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	// Interface indices and names are namespace-local. Verify both endpoints
	// of this read without entering a namespace or consulting host sysfs.
	var sockNS, tunNS unix.Stat_t
	if err := readFD(sock, func(fd int) error { return readNetworkNamespace(fd, unix.SIOCGSKNS, &sockNS) }); err != nil {
		return 0, 0, err
	}
	ifreq, _ := unix.NewIfreq("")
	if err := readFD(fd, func(fd int) error {
		if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, ifreq); err != nil {
			return err
		}
		return readNetworkNamespace(fd, unix.TUNGETDEVNETNS, &tunNS)
	}); err != nil {
		return 0, 0, err
	}
	if sockNS.Dev != tunNS.Dev || sockNS.Ino != tunNS.Ino {
		return 0, 0, errors.New("PGW-U: TUN and statistics socket namespaces differ")
	}
	return decodeTUNDrops(messages[0], t.index, ifreq.Name())
}

func readFD(raw syscall.RawConn, read func(int) error) error {
	var result error
	if err := raw.Control(func(fd uintptr) { result = read(int(fd)) }); err != nil {
		return err
	}
	return result
}

func readNetworkNamespace(fd int, request uint, stat *unix.Stat_t) error {
	ns, err := unix.IoctlRetInt(fd, request)
	if err != nil {
		return err
	}
	defer unix.Close(ns)
	return unix.Fstat(ns, stat)
}

func decodeTUNDrops(m netlink.Message, index uint32, name string) (rx, tx uint64, err error) {
	if m.Header.Type != unix.RTM_NEWLINK || len(m.Data) < unix.SizeofIfInfomsg || binary.NativeEndian.Uint32(m.Data[4:8]) != index {
		return 0, 0, errors.New("PGW-U: unexpected TUN link reply")
	}
	attrs, err := netlink.NewAttributeDecoder(m.Data[unix.SizeofIfInfomsg:])
	if err != nil {
		return 0, 0, err
	}
	var linkName string
	var stats []byte
	for attrs.Next() {
		switch attrs.Type() {
		case unix.IFLA_IFNAME:
			linkName = attrs.String()
		case unix.IFLA_STATS64:
			stats = attrs.Bytes()
		}
	}
	if err := attrs.Err(); err != nil {
		return 0, 0, err
	}
	// linux/if_link.h, struct rtnl_link_stats64: six u64 packet/byte/error
	// counts precede rx_dropped and tx_dropped. The kernel may append fields.
	if name == "" || linkName != name || len(stats) < 8*8 {
		return 0, 0, errors.New("PGW-U: no matching attached TUN with 64-bit link counters")
	}
	return binary.NativeEndian.Uint64(stats[48:56]), binary.NativeEndian.Uint64(stats[56:64]), nil
}
