//go:build !linux

package fastpath

import (
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

type Backend struct{}

func Open(Config, *rules.Store) (*Backend, error) {
	return nil, errors.New("sgwu fastpath: TCX and XDP are available only on Linux")
}

func (*Backend) Mode() string                         { return "unavailable" }
func (*Backend) Counters() dataplane.FastPathCounters { return dataplane.FastPathCounters{} }
func (*Backend) Usage() []dataplane.UsageMeasurement  { return nil }
func (*Backend) SessionUsage(uint64) []dataplane.UsageMeasurement {
	return nil
}
func (*Backend) SessionChanged(uint64) {}
func (*Backend) SessionDeleted(uint64) {}
func (*Backend) Close() error          { return nil }
