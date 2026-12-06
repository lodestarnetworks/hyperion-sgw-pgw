//go:build !linux

package dataplane

import (
	"errors"
	"os"
)

var osErrClosed = os.ErrClosed

func openPacketDevice(string, uint32, uint16, bool, bool) (packetDevice, error) {
	return nil, errors.New("pgwu dataplane: TUN is supported only on Linux")
}
