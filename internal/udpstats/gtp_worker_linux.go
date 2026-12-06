//go:build linux

package udpstats

import (
	"context"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func socketOption(conn syscall.RawConn, set func(int) error) error {
	var optionErr error
	if err := conn.Control(func(fd uintptr) { optionErr = set(int(fd)) }); err != nil {
		return err
	}
	return optionErr
}

func ListenGTPWorker(addr netip.AddrPort, count int) (*net.UDPConn, error) {
	if count == 1 {
		return net.ListenUDP(gtpNetwork(addr.Addr()), net.UDPAddrFromAddrPort(addr))
	}
	cfg := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		return socketOption(conn, func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) })
	}}
	packet, err := cfg.ListenPacket(context.Background(), gtpNetwork(addr.Addr()), addr.String())
	if err != nil {
		return nil, err
	}
	return packet.(*net.UDPConn), nil
}

// Keep each user tunnel and its End Marker on the same worker. GTP-U control
// messages go to worker zero. Ordinary parsing and peer checks still apply.
func SteerGTPTunnels(conn *net.UDPConn, count int) error {
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 1},
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: 254, Jf: 4},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_ALU | unix.BPF_MUL | unix.BPF_K, K: 2654435761},
		{Code: unix.BPF_ALU | unix.BPF_RSH | unix.BPF_K, K: uint32(32 - bits.TrailingZeros32(uint32(count)))},
		{Code: unix.BPF_RET | unix.BPF_A},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	return socketOption(raw, func(fd int) error {
		return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_REUSEPORT_CBPF,
			&unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
	})
}
