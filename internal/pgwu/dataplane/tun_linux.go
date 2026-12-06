//go:build linux

package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
)

const (
	tunSetIFF = 0x400454ca
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
)

var osErrClosed = os.ErrClosed

type tunDevice struct {
	file  *os.File
	name  string
	index uint32 // first queue only, captured while attaching the descriptor
}

func openPacketDevice(name string, mtu uint32, txQueueLength uint16, multiQueue, first bool) (packetDevice, error) {
	if name == "" {
		name = "lspgwu0"
	}
	if len(name) > 15 {
		return nil, errors.New("pgwu dataplane: tunnel name exceeds 15 bytes")
	}
	// A pollable descriptor lets cancellation interrupt a pending TUN read.
	// Configure it before handing it to os.File so Fd() never resets blocking mode.
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var request [40]byte
	copy(request[:16], name)
	flags := uint16(iffTUN | iffNoPI)
	if multiQueue {
		flags |= unix.IFF_MULTI_QUEUE
	}
	// A nonzero queue length is set only on a link created by this process.
	// Preserve legacy single-queue attachment to an existing TUN when unset.
	if first && (multiQueue || txQueueLength != 0) {
		flags |= unix.IFF_TUN_EXCL
	}
	binary.NativeEndian.PutUint16(request[16:18], flags)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&request[0])))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("create TUN %s: %w", name, errno)
	}
	actualEnd := 0
	for actualEnd < 16 && request[actualEnd] != 0 {
		actualEnd++
	}
	actual := string(request[:actualEnd])
	var index uint32
	setting := "MTU"
	req, err := unix.NewIfreq(actual)
	if err == nil {
		var ctl int
		ctl, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			req.SetUint32(mtu)
			err = unix.IoctlIfreq(ctl, unix.SIOCSIFMTU, req)
			if err == nil && first {
				// Lost observability alone must not prevent a legacy attachment.
				indexErr := unix.IoctlIfreq(ctl, unix.SIOCGIFINDEX, req)
				if indexErr == nil {
					index = req.Uint32()
				}
				if txQueueLength != 0 {
					setting = "transmit queue length"
					err = indexErr
					if err == nil {
						err = setTUNQueueLength(index, txQueueLength)
					}
				}
			}
			_ = unix.Close(ctl)
		}
	}
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("configure TUN %s %s: %w", actual, setting, err)
	}
	return &tunDevice{file: os.NewFile(uintptr(fd), "/dev/net/tun"), name: actual, index: index}, nil
}

// Use rtnetlink for this namespace-owned interface. The legacy queue-length ioctl
// requires initial-namespace privileges even when the caller owns the TUN.
func setTUNQueueLength(index uint32, packets uint16) error {
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.IFLA_TXQLEN, Data: nlenc.Uint32Bytes(uint32(packets))}})
	if err != nil {
		return err
	}
	route, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return err
	}
	defer route.Close()
	info := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(info[4:8], index)
	_, err = route.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_NEWLINK, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append(info, attrs...),
	})
	return err
}

func (t *tunDevice) Read(packet []byte) (int, error)  { return t.file.Read(packet) }
func (t *tunDevice) Write(packet []byte) (int, error) { return t.file.Write(packet) }
func (t *tunDevice) Close() error                     { return t.file.Close() }
func (t *tunDevice) Name() string                     { return t.name }
