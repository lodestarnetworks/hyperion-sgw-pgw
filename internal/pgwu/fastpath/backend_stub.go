//go:build !linux

package fastpath

import (
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

// Backend is unavailable outside Linux.
type Backend struct{}

var _ dataplane.FastPath = (*Backend)(nil)

func Open(Config) (*Backend, error) {
	return nil, errors.New("pgwu fastpath: TCX and XDP require Linux")
}

func (*Backend) Mode() string                     { return "ebpf-tcx" }
func (*Backend) ReconcileSession(rules.Session)   {}
func (*Backend) DeleteSession(uint64)             {}
func (*Backend) Usage() []dataplane.FastPathUsage { return nil }
func (*Backend) SessionUsage(uint64) []dataplane.FastPathUsage {
	return nil
}
func (*Backend) Counters() dataplane.FastPathCounters { return dataplane.FastPathCounters{} }
func (*Backend) Close() error                         { return nil }
