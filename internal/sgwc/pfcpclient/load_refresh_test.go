package pfcpclient

import (
	"math"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestLoadReportsAcrossWrapAndRetransmission(t *testing.T) {
	var state loadState
	start := time.Unix(1000, 0)
	observe := func(seq uint32, metric uint8, after time.Duration) {
		l, err := pfcp.NewLoadControlIE(pfcp.LoadControl{Sequence: seq, Metric: metric})
		if err != nil {
			t.Fatal(err)
		}
		o, err := pfcp.NewOverloadControlIE(pfcp.OverloadControl{Sequence: seq, Reduction: metric, Validity: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		state.observe([]pfcp.IE{l, o}, start.Add(after))
	}
	observe(math.MaxUint32, 50, 0)
	observe(0, 75, 30*time.Second)
	observe(math.MaxUint32, 50, 40*time.Second)
	observe(0, 75, 80*time.Second)
	if got := state.current(start.Add(85 * time.Second)); got.Metric != 75 || got.Reduction != 75 {
		t.Fatalf("wrapped sequence: %+v", got)
	}
	if got := state.current(start.Add(95 * time.Second)); got.Reduction != 0 {
		t.Fatalf("retransmission extended overload: %+v", got)
	}
}
