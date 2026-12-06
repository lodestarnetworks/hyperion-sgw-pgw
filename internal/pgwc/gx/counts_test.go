package gx

import (
	"runtime"
	"testing"
)

// Model a completed close removing the last retained, closing binding. An
// observer must see either journalled generation, even while it is changing.
func TestBindingCountsDescribeOneGeneration(t *testing.T) {
	peer := &Peer{}
	empty, active := map[string]binding{}, map[string]binding{"one": {}}
	none, closing := map[string]bool{}, map[string]bool{"one": true}
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-start
		for i := 0; i < 100000; i++ {
			peer.bindings, peer.closing = active, closing
			peer.publishBindingCounts()
			peer.bindings, peer.closing = empty, none
			peer.publishBindingCounts()
		}
	}()
	close(start)
	for {
		for i := 0; i < 100; i++ {
			total, closing := peer.BindingCounts()
			if total != closing {
				<-done
				t.Fatalf("scrape combined different published generations: %d retained, %d closing", total, closing)
			}
		}
		select {
		case <-done:
			return
		default:
			runtime.Gosched()
		}
	}
}
