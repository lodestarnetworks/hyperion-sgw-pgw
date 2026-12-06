package dataplane

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
)

type udpWorker struct {
	packets atomic.Uint64
	conn    *net.UDPConn
	reader  *udpstats.Reader
}

func closeWorkers(workers []*udpWorker) error {
	var result error
	for _, worker := range workers {
		if err := worker.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func openWorkers(address netip.AddrPort, count, bufferBytes int) ([]*udpWorker, error) {
	workers := make([]*udpWorker, 0, count)
	for i := 0; i < count; i++ {
		conn, err := udpstats.ListenGTPWorker(address, count)
		if err != nil {
			_ = closeWorkers(workers)
			return nil, err
		}
		workers = append(workers, &udpWorker{conn: conn})
		if err = conn.SetReadBuffer(bufferBytes); err == nil {
			err = conn.SetWriteBuffer(bufferBytes)
		}
		if err == nil {
			workers[i].reader, err = udpstats.NewReader(conn)
			if err == nil {
				err = workers[i].reader.EnableReceiveTOS()
			}
		}
		if err != nil {
			_ = closeWorkers(workers)
			return nil, err
		}
		if i == 0 {
			address = conn.LocalAddr().(*net.UDPAddr).AddrPort()
		}
	}
	if count > 1 {
		if err := udpstats.SteerGTPTunnels(workers[0].conn, count); err != nil {
			_ = closeWorkers(workers)
			return nil, err
		}
	}
	return workers, nil
}
