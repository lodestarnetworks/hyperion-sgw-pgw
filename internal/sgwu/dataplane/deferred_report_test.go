package dataplane

import (
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/reporting"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func TestDeferredReportingTracksOnlyRetainedHeads(t *testing.T) {
	const hold = time.Minute
	b, err := newPacketBuffer([]BufferClassConfig{{MaxPackets: 8, MaxBytes: 100, MaxPacketsPerBearer: 2, HoldTime: hold}})
	if err != nil {
		t.Fatal(err)
	}
	f := &Forwarder{buffers: b}
	check := func(pending, retained, admitted, removed uint64) {
		t.Helper()
		got := b.counters().DeferredPaging
		want := telemetry.DeferredPaging{Pending: pending, Retained: retained, Admitted: admitted, Removed: removed}
		if got != want {
			t.Fatalf("deferred offers: got %+v, want %+v", got, want)
		}
	}
	start := time.Now()
	makeReport := func(id uint64) reporting.Buffered {
		t.Helper()
		key := bufferKey{id, 2}
		first := b.enqueue(key, 9, 0, []byte{1}, 1, start)
		report := reporting.Buffered{UPSEID: id, PDRID: 2, First: first}
		if !f.RememberDeferredReport(report) {
			t.Fatal("retained head declined")
		}
		return report
	}
	first := makeReport(10)
	expired := makeReport(11)
	purged := makeReport(12)
	replaced := makeReport(13)
	last := makeReport(14)
	if !f.RememberDeferredReport(first) || f.RememberDeferredReport(reporting.Buffered{UPSEID: 99, PDRID: 2, First: start}) || b.deferred.Len() != 5 {
		t.Fatal("duplicate, absent bearer, or FIFO bound")
	}
	check(5, 5, 0, 0)
	// Advance the head of just one bearer. A surviving second packet cannot
	// inherit a pending notification for the old first packet.
	key := bufferKey{expired.UPSEID, 2}
	b.enqueue(key, 9, 0, []byte{2}, 1, start.Add(time.Second))
	b.mu.Lock()
	b.queues[key].frames[0].enqueued = start.Add(-hold)
	b.mu.Unlock()
	if b.expire(start) != 1 || b.first(key).IsZero() {
		t.Fatal("partial expiry")
	}
	b.purgeSession(purged.UPSEID)
	key = bufferKey{replaced.UPSEID, 2}
	old := b.drain(key)
	b.restore(key, old.pool, 9, old.frames)
	if f.metrics.downlinkReports.Load() != 0 {
		t.Fatal("unadmitted counted")
	}
	check(2, 5, 0, 3)
	for index, want := range []reporting.Buffered{first, last} {
		var observed bool
		if !f.RetryDeferredReport(func(got reporting.Buffered) bool {
			// A dequeued marker undergoing admission still belongs to its episode.
			check(uint64(2-index), 5, uint64(index), 3)
			// This takes the buffer lock again. The scheduler callback must run outside it.
			observed = got == want && f.FirstBufferedPacket(got.UPSEID, got.PDRID).Equal(got.First)
			return observed
		}) || !observed {
			t.Fatal("wrong FIFO order or expired head retained")
		}
	}
	check(0, 5, 2, 3)
	if f.RetryDeferredReport(func(reporting.Buffered) bool { t.Fatal("extra offer"); return true }) || f.metrics.downlinkReports.Load() != 2 {
		t.Fatal("incorrect final admission count")
	}
}

func TestDeferredMarkerReplacementAndDirectAdmission(t *testing.T) {
	b, err := newPacketBuffer([]BufferClassConfig{{MaxPackets: 1, MaxBytes: 4, MaxPacketsPerBearer: 1, HoldTime: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	f := &Forwarder{buffers: b}
	first := b.enqueue(bufferKey{10, 2}, 9, 0, []byte{1}, 1, time.Now())
	original := reporting.Buffered{UPSEID: 10, PDRID: 2, First: first, BufferEpoch: 3}
	next := original
	next.BufferEpoch++
	if !f.RememberDeferredReport(original) || !f.RememberDeferredReport(original) ||
		!f.RememberDeferredReport(next) || !f.RememberDeferredReport(next) {
		t.Fatal("retention")
	}
	f.ForgetDeferredReport(next)
	f.ForgetDeferredReport(next)
	if !f.RememberDeferredReport(next) || !f.RetryDeferredReport(func(reporting.Buffered) bool { return false }) {
		t.Fatal("stale retry")
	}
	if !f.RememberDeferredReport(next) {
		t.Fatal("new offer")
	}
	f.ForgetDeferredReport(original)
	want := telemetry.DeferredPaging{Pending: 1, Retained: 4, Admitted: 1, Removed: 2}
	if got := b.counters().DeferredPaging; got != want {
		t.Fatalf("obsolete direct admission changed current marker: got %+v, want %+v", got, want)
	}
	if !f.RetryDeferredReport(func(got reporting.Buffered) bool { return got == next }) {
		t.Fatal("current marker lost its retry")
	}
	want = telemetry.DeferredPaging{Retained: 4, Admitted: 2, Removed: 2}
	if got := b.counters().DeferredPaging; got != want {
		t.Fatalf("replaced and direct admissions: got %+v, want %+v", got, want)
	}
}
