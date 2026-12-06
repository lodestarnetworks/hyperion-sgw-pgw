// Package reporting describes SGW-U notifications shared by the packet buffer and Sxa.
package reporting

import (
	"net/netip"
	"time"
)

// Buffered identifies the retained first packet and its reporting policy.
// BufferEpoch, Owner and Recovery fence a second admission attempt after contention.
type Buffered struct {
	UPSEID      uint64
	PDRID       uint16
	QCI, ARP    uint8
	First       time.Time
	Delay       time.Duration
	BufferEpoch uint64
	Owner       netip.AddrPort
	Recovery    time.Time
}
