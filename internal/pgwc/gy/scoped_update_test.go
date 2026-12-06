package gy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestCCAUpdateChangesOnlyRequestedRatingGroup(t *testing.T) {
	for _, response := range []string{"renewed", "unsolicited", "omitted"} {
		t.Run(response, func(t *testing.T) {
			ocs := startOCS(t, "ocs.test", func(request ccr) reply {
				other := grant(200, 0)
				other.RatingGroup = 200
				if request.Kind == requestInitial {
					return reply{Grants: []Grant{grant(100, 0), other}}
				}
				other.Units.Total = 5000 // unsolicited, even though it is a known group
				switch response {
				case "omitted":
					return reply{Grants: []Grant{other}}
				case "unsolicited":
					return reply{Grants: []Grant{grant(100, 0), other}}
				default:
					return reply{Grants: []Grant{grant(100, 0)}}
				}
			})
			control := newControl()
			client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
			client.cfg.RatingGroups["internet"] = []RatingGroupConfig{{RatingGroup: 100}, {RatingGroup: 200}}
			stop := run(t, client)
			defer stop()
			initial, err := initiate(client, Subscriber{Pseudonym: "fixture"})
			if err != nil || len(initial.Quotas) != 2 {
				t.Fatalf("initial grant: %+v %v", initial, err)
			}
			ocs.next(t)
			if err := client.Commit(1); err != nil {
				t.Fatal(err)
			}
			client.Usage(1, []usagereport.Report{
				report(QuotaURRBase+1, pfcp.UsageReportTriggerImmediate, 70, 60),
				report(QuotaURRBase, pfcp.UsageReportTriggerVolumeQuota, 100, 0),
			})
			request := ocs.next(t)
			if request.Kind != requestUpdate || len(request.Groups) != 1 || request.Groups[100].Used.Input != 100 {
				t.Fatalf("unexpected CCR-U: %+v", request)
			}
			updated := awaitQuota(t, control)
			want := uint64(100)
			if response == "omitted" {
				want = 0
			}
			if len(updated) != 1 || updated[0].URRID != QuotaURRBase || !updated[0].HasTotal || updated[0].VolumeTotal != want {
				t.Fatalf("unexpected updated URRs: %+v", updated)
			}
			client.mu.Lock()
			defer client.mu.Unlock()
			other := client.byCPSEID[1].Groups[1]
			if other.Grant.Units.Total != 200 || other.Used.Input != 70 || other.Used.Output != 60 || client.byCPSEID[1].Groups[0].Update {
				t.Fatal("CCA-U changed unrelated credit or left the answered request outstanding")
			}
		})
	}
}

type lostQuotaAnswer struct {
	*fakeControl
	entered chan struct{}
	finish  chan struct{}
}

func (c *lostQuotaAnswer) ApplyQuota(_ context.Context, _ uint64, quotas []Quota) error {
	c.applied <- quotas
	close(c.entered)
	<-c.finish
	return errors.New("response lost after installation")
}

func TestAmbiguousQuotaReplacementReleasesWithoutReplaying(t *testing.T) {
	dir := t.TempDir()
	ocs := startOCS(t, "ocs.test", func(ccr) reply { return reply{Grants: []Grant{grant(100, 0)}} })
	callbacks := &lostQuotaAnswer{fakeControl: newControl(), entered: make(chan struct{}), finish: make(chan struct{})}
	client := testClient(t, dir, callbacks.fakeControl, FailureTerminate, nil, ocs)
	client.control = callbacks
	stop := run(t, client)
	defer stop()
	if _, err := initiate(client, Subscriber{Pseudonym: "fixture"}); err != nil {
		t.Fatal(err)
	}
	ocs.next(t)
	if err := client.Commit(1); err != nil {
		t.Fatal(err)
	}
	client.Usage(1, []usagereport.Report{report(QuotaURRBase, pfcp.UsageReportTriggerVolumeQuota, 100, 0)})
	select {
	case <-callbacks.entered:
	case <-time.After(5 * time.Second):
		close(callbacks.finish)
		t.Fatal("no PFCP grant installation")
	}
	// A write during the in-flight PFCP procedure must retain a release
	// intent in the same journal format the preceding release understands.
	client.Usage(1, []usagereport.Report{report(QuotaURRBase, pfcp.UsageReportTriggerVolumeQuota, 20, 0)})
	// Simulate a crash at the response boundary by replaying a copy of
	// the durable journal while the first process is still waiting for PFCP.
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.gy"))
	close(callbacks.finish)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-callbacks.released:
	case <-time.After(2 * time.Second):
		t.Fatal("indeterminate quota installation did not release the PDN")
	}
	if len(callbacks.applied) != 1 || client.Stats().ApplyFailures != 1 {
		t.Fatal("repeated or unreported ambiguous installation")
	}
	replayDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(replayDir, "pgw-c.gy"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	recoveredControl := newControl()
	recovered := testClient(t, replayDir, recoveredControl, FailureTerminate, []LivePDN{{CPSEID: 1, ChargingID: 0x01020304, APN: "internet"}}, ocs)
	stopRecovered := run(t, recovered)
	defer stopRecovered()
	select {
	case <-recoveredControl.released:
	case <-time.After(2 * time.Second):
		t.Fatal("recovered in-flight installation did not release")
	}
	if len(recoveredControl.applied) != 0 || recovered.Stats().Requests[requestUpdate] != 0 {
		t.Fatal("restart regranted ambiguous credit")
	}
}
