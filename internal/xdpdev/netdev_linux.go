//go:build linux

package xdpdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
)

// The netdev generic-netlink family (include/uapi/linux/netdev.h, Linux 6.3).
const (
	netdevFamilyName        = "netdev"
	netdevFamilyVersion     = 1
	netdevCmdDevGet         = 1
	netdevAttrIfindex       = 1
	netdevAttrXDPFeatures   = 3
	netdevXDPActNDOTransmit = 4 // NETDEV_XDP_ACT_NDO_XMIT
)

// Netdev queries device XDP features over generic netlink.
type Netdev struct {
	mu     sync.Mutex
	conn   *genetlink.Conn
	family uint16
}

var _ Prober = (*Netdev)(nil)

// OpenNetdev resolves the netdev family. It fails on kernels before 6.3,
// which cannot report whether a redirect target transmits XDP frames.
func OpenNetdev() (*Netdev, error) {
	conn, err := genetlink.Dial(&netlink.Config{Strict: true})
	if err != nil {
		return nil, fmt.Errorf("xdpdev: open generic netlink: %w", err)
	}
	family, err := conn.GetFamily(netdevFamilyName)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("xdpdev: resolve the %q generic-netlink family (Linux 6.3 or later): %w", netdevFamilyName, err)
	}
	return &Netdev{conn: conn, family: family.ID}, nil
}

// Features returns the device's NETDEV_XDP_ACT_* bit set.
func (n *Netdev) Features(ifindex int) (uint64, error) {
	encoder := netlink.NewAttributeEncoder()
	encoder.Uint32(netdevAttrIfindex, uint32(ifindex))
	data, err := encoder.Encode()
	if err != nil {
		return 0, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conn == nil {
		return 0, errors.New("xdpdev: closed")
	}
	messages, err := n.conn.Execute(genetlink.Message{
		Header: genetlink.Header{Command: netdevCmdDevGet, Version: netdevFamilyVersion}, Data: data,
	}, n.family, netlink.Request)
	if err != nil {
		return 0, fmt.Errorf("xdpdev: netdev get ifindex %d: %w", ifindex, err)
	}
	if len(messages) != 1 {
		return 0, fmt.Errorf("xdpdev: netdev get ifindex %d: %d replies", ifindex, len(messages))
	}
	decoder, err := netlink.NewAttributeDecoder(messages[0].Data)
	if err != nil {
		return 0, err
	}
	var features uint64
	found := false
	for decoder.Next() {
		if decoder.Type() == netdevAttrXDPFeatures {
			raw := decoder.Bytes()
			if len(raw) != 8 {
				return 0, fmt.Errorf("xdpdev: ifindex %d: XDP features attribute of %d bytes", ifindex, len(raw))
			}
			features, found = binary.NativeEndian.Uint64(raw), true
		}
	}
	if err := decoder.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("xdpdev: ifindex %d: no XDP features attribute", ifindex)
	}
	return features, nil
}

// CanTransmit reports NETDEV_XDP_ACT_NDO_XMIT.
func (n *Netdev) CanTransmit(ifindex int) (bool, error) {
	features, err := n.Features(ifindex)
	if err != nil {
		return false, err
	}
	return features&netdevXDPActNDOTransmit != 0, nil
}

// Close releases the netlink socket.
func (n *Netdev) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conn == nil {
		return nil
	}
	err := n.conn.Close()
	n.conn = nil
	return err
}
