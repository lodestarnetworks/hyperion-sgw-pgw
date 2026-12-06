package usagereport

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type meters struct {
	mu   sync.Mutex
	list []Measurement
}

func (m *meters) set(list ...Measurement) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.list = append([]Measurement(nil), list...)
}

func (m *meters) snapshot() []Measurement {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Measurement(nil), m.list...)
}

// A Query URR (TS 29.244 clause 7.5.5.2) and the Session Deletion Response
// (clause 7.5.7.2) report the usage since the last report, continuing the
// sequence the asynchronous Session Report Requests use.
func TestImmediateReportsContinueTheSequence(t *testing.T) {
	source := &meters{}
	source.set(Measurement{UPSEID: 7, URRID: 1, UplinkPackets: 2, UplinkBytes: 2000, ThresholdEvents: 1},
		Measurement{UPSEID: 7, URRID: 2, DownlinkPackets: 1, DownlinkBytes: 100},
		Measurement{UPSEID: 8, URRID: 1, UplinkPackets: 9, UplinkBytes: 9000})
	delivered := make(chan Report, 4)
	release := make(chan struct{})
	emitter, err := NewEmitter(EmitterConfig{
		PollInterval: time.Hour, ReportTimeout: time.Second, Workers: 1, QueueSize: 4,
		Snapshot:      source.snapshot,
		ResolveCPSEID: func(uint64) (uint64, bool) { return 70, true },
		Send: func(ctx context.Context, _ uint64, report Report) error {
			select {
			case <-release:
				delivered <- report
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	// The poll creates a threshold report for URR 1 that is not delivered yet.
	emitter.poll(now)
	if stats := emitter.Stats(); stats.PendingReports != 1 {
		t.Fatalf("pending = %d", stats.PendingReports)
	}

	source.set(Measurement{UPSEID: 7, URRID: 1, UplinkPackets: 3, UplinkBytes: 2500, ThresholdEvents: 1},
		Measurement{UPSEID: 7, URRID: 2, DownlinkPackets: 1, DownlinkBytes: 100},
		Measurement{UPSEID: 8, URRID: 1, UplinkPackets: 9, UplinkBytes: 9000})
	query, err := emitter.Prepare(70, 7, []uint32{1}, pfcp.UsageReportTriggerImmediate, now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(query.Reports) != 2 {
		t.Fatalf("query reports = %+v", query.Reports)
	}
	pending, immediate := query.Reports[0], query.Reports[1]
	if pending.Sequence != 0 || pending.Trigger != pfcp.UsageReportTriggerVolumeThreshold || pending.UplinkBytes != 2000 {
		t.Fatalf("pending report = %+v", pending)
	}
	if immediate.Sequence != 1 || immediate.Trigger != pfcp.UsageReportTriggerImmediate || immediate.UplinkBytes != 500 || immediate.UplinkPackets != 1 ||
		!immediate.EndTime.Equal(now.Add(5*time.Second)) {
		t.Fatalf("immediate report = %+v", immediate)
	}
	// A second transaction cannot prepare the same URR meanwhile.
	if _, err := emitter.Prepare(70, 7, []uint32{1}, pfcp.UsageReportTriggerImmediate, now); err == nil {
		t.Fatal("prepared one URR twice")
	}
	// A rejected modification leaves the URR as it was.
	query.Abort()
	again, err := emitter.Prepare(70, 7, []uint32{1}, pfcp.UsageReportTriggerImmediate, now.Add(5*time.Second))
	if err != nil || len(again.Reports) != 2 || again.Reports[1].Sequence != 1 {
		t.Fatalf("after abort %+v %v", again, err)
	}
	again.Commit(false)

	// The ledger accepts the response's reports and later ignores the
	// retransmitted Session Report Request.
	ledger, err := OpenLedger(LedgerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	recovery := now.Add(-time.Hour)
	accepted, err := ledger.Accept(recovery, again.Reports)
	if err != nil || accepted.Accepted != 2 || len(accepted.Reports) != 2 {
		t.Fatalf("accept %+v %v", accepted, err)
	}
	if dup, err := ledger.Accept(recovery, again.Reports[:1]); err != nil || dup.Duplicate != 1 || len(dup.Reports) != 0 {
		t.Fatalf("duplicate %+v %v", dup, err)
	}

	// Deletion reports every URR of the session, zero usage included, and
	// forgets them; the other session is untouched.
	source.set(Measurement{UPSEID: 7, URRID: 1, UplinkPackets: 3, UplinkBytes: 2500, ThresholdEvents: 1},
		Measurement{UPSEID: 7, URRID: 2, DownlinkPackets: 1, DownlinkBytes: 100},
		Measurement{UPSEID: 8, URRID: 1, UplinkPackets: 9, UplinkBytes: 9000})
	final, err := emitter.Prepare(70, 7, nil, pfcp.UsageReportTriggerTermination, now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Reports) != 2 {
		t.Fatalf("final reports = %+v", final.Reports)
	}
	for _, report := range final.Reports {
		if report.Trigger != pfcp.UsageReportTriggerTermination {
			t.Fatalf("final trigger %+v", report)
		}
		switch report.URRID {
		case 1:
			if report.Sequence != 2 || report.TotalBytes() != 0 {
				t.Fatalf("final URR 1 = %+v", report)
			}
		case 2:
			if report.Sequence != 0 || report.DownlinkBytes != 100 {
				t.Fatalf("final URR 2 = %+v", report)
			}
		}
		ie, err := EncodeAs(pfcp.IEUsageReportSessionDeletion, report)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(70, ie)
		if err != nil || decoded.Sequence != report.Sequence || decoded.Trigger != report.Trigger {
			t.Fatalf("decode deletion report %+v %v", decoded, err)
		}
	}
	if accepted, err := ledger.Accept(recovery, final.Reports); err != nil || accepted.Accepted != 2 {
		t.Fatalf("final accept %+v %v", accepted, err)
	}
	final.Commit(true)
	emitter.mu.Lock()
	for key := range emitter.states {
		if key.upSEID == 7 {
			t.Errorf("deleted session state %+v kept", key)
		}
	}
	emitter.mu.Unlock()
	if got := emitter.ImmediateReports(); got != 4 {
		t.Fatalf("immediate reports = %d", got)
	}

	// The asynchronous delivery of the included report is harmless now.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { emitter.Run(ctx); close(done) }()
	close(release)
	cancel()
	<-done
	if _, err := emitter.Prepare(70, 7, []uint32{9}, pfcp.UsageReportTriggerImmediate, now); err == nil {
		t.Fatal("prepared an unmeasured URR")
	}
}

func TestEncodeAsRejectsOtherIEs(t *testing.T) {
	report := Report{CPSEID: 1, URRID: 1, Trigger: pfcp.UsageReportTriggerTermination,
		StartTime: time.Unix(100, 0), EndTime: time.Unix(101, 0)}
	if _, err := EncodeAs(pfcp.IEURRID, report); err == nil {
		t.Fatal("encoded a usage report as a URR ID")
	}
	if _, err := Decode(1, pfcp.IE{Type: pfcp.IECreateURR}); err == nil || errors.Is(err, nil) {
		t.Fatal("decoded a Create URR as a usage report")
	}
}

// Freeze a poll after it has read old counters, while an immediate query
// requests newer ones. Both reads must advance the baseline in sample order.
func TestPollCannotRollBackImmediateUsage(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	first := Measurement{UPSEID: 7, URRID: 1, UplinkBytes: 20}
	newer := first
	newer.UplinkBytes = 40
	emitter, err := NewEmitter(EmitterConfig{
		Snapshot: func() []Measurement {
			close(entered)
			<-resume
			return []Measurement{first}
		},
		SessionSnapshot: func(uint64) []Measurement { return []Measurement{newer} },
		ResolveCPSEID:   func(uint64) (uint64, bool) { return 70, true },
		Send:            func(context.Context, uint64, Report) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	polled := make(chan struct{})
	go func() { emitter.poll(now); close(polled) }()
	<-entered
	queryDone, started := make(chan error, 1), make(chan struct{})
	go func() {
		close(started)
		q, err := emitter.Prepare(70, 7, nil, pfcp.UsageReportTriggerImmediate, now)
		if err == nil {
			q.Commit(false)
		}
		queryDone <- err
	}()
	<-started
	select {
	case err := <-queryDone:
		close(resume)
		<-polled
		t.Fatalf("query overtook an older sample: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(resume)
	<-polled
	if err := <-queryDone; err != nil {
		t.Fatal(err)
	}
	final, err := emitter.Prepare(70, 7, nil, pfcp.UsageReportTriggerTermination, now)
	if err != nil || len(final.Reports) != 1 || final.Reports[0].Sequence != 1 || final.Reports[0].TotalBytes() != 0 || emitter.Stats().CounterResets != 0 {
		t.Fatalf("collected the same bytes twice: %+v, %v", final, err)
	}
	final.Commit(true)
}
