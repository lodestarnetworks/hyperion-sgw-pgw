package pfcpserver

import (
	"testing"
	"time"
)

func TestSustainedOverloadRefreshesSequenceAndThenClears(t *testing.T) {
	var reporter loadReporter
	start := time.Unix(1000, 0)
	for _, tc := range []struct {
		after     time.Duration
		reduction uint8
		send      bool
		sequence  uint32
	}{
		{0, 0, false, 0},
		{time.Second, 50, true, 1},
		{29 * time.Second, 50, true, 1},
		{31 * time.Second, 50, true, 2},
		{55 * time.Second, 75, true, 3},
		{130 * time.Second, 0, true, 4},
		{160 * time.Second, 0, true, 4},
		{191 * time.Second, 0, false, 4},
	} {
		if got := reporter.updateOverload(tc.reduction, start.Add(tc.after)); got != tc.send || reporter.overSeq != tc.sequence {
			t.Errorf("at %v: publish %v, sequence %d; want %v, %d", tc.after, got, reporter.overSeq, tc.send, tc.sequence)
		}
	}
}
