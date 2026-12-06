package pfcpserver

import (
	"sync"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// TS 29.244 clause 7.5.4.10 and 7.5.7.2: the SGW-U answers a Query URR and a
// Session Deletion with each URR's usage since its last report, measured from
// that session alone, and a rejected query keeps the report sequence.
func TestQueryAndDeletionCarryUsageReports(t *testing.T) {
	lab := newReplayLab(t, 1)
	stored, ok := lab.store.FindByCPSEID(lab.sessions[0].PFCPControlSEID)
	if !ok {
		t.Fatal("fixture missing session")
	}
	var mu sync.Mutex
	uplink, downlink := uint64(1000), uint64(2000)
	if err := lab.server.SetUsageSources(func() []usagereport.Measurement {
		t.Error("an immediate report read every session")
		return nil
	}, func(upSEID uint64) []usagereport.Measurement {
		mu.Lock()
		defer mu.Unlock()
		if upSEID != stored.UPSEID {
			return nil
		}
		return []usagereport.Measurement{{UPSEID: upSEID, URRID: 1, UplinkPackets: 2, DownlinkPackets: 3, UplinkBytes: uplink, DownlinkBytes: downlink}}
	}); err != nil {
		t.Fatal(err)
	}
	lab.server.mu.RLock()
	owner := lab.server.sessionOwner[stored.UPSEID]
	lab.server.mu.RUnlock()
	request := func(messageType uint8, ies ...pfcp.IE) *pfcp.Message {
		t.Helper()
		response, err := lab.server.handle(lab.ctx, owner, pfcp.Message{
			Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: messageType, SEID: stored.UPSEID, SequenceNumber: 77},
			IEs:    ies,
		})
		if err != nil || response == nil {
			t.Fatalf("response %v %v", response, err)
		}
		return response
	}
	reports := func(response *pfcp.Message, container uint16) []usagereport.Report {
		t.Helper()
		var out []usagereport.Report
		for _, ie := range pfcp.FindAllIEs(response.IEs, container) {
			report, err := usagereport.Decode(stored.CPSEID, ie)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, report)
		}
		return out
	}

	unknown, _ := pfcp.NewQueryURRIE(99)
	if cause := causeOf(t, request(pfcp.MessageSessionModificationRequest, unknown)); cause != pfcp.CauseRequestRejected {
		t.Fatalf("query of an unknown URR: cause %d", cause)
	}
	query, _ := pfcp.NewQueryURRIE(1)
	response := request(pfcp.MessageSessionModificationRequest, query)
	got := reports(response, pfcp.IEUsageReportSessionModification)
	if causeOf(t, response) != pfcp.CauseRequestAccepted || len(got) != 1 || got[0].URRID != 1 || got[0].Sequence != 0 ||
		got[0].Trigger != pfcp.UsageReportTriggerImmediate || got[0].UplinkBytes != 1000 || got[0].DownlinkBytes != 2000 {
		t.Fatalf("query reports %+v", got)
	}

	mu.Lock()
	uplink, downlink = 1500, 2600
	mu.Unlock()
	response = request(pfcp.MessageSessionDeletionRequest)
	got = reports(response, pfcp.IEUsageReportSessionDeletion)
	if causeOf(t, response) != pfcp.CauseRequestAccepted || len(got) != 1 || got[0].Sequence != 1 ||
		got[0].Trigger != pfcp.UsageReportTriggerTermination || got[0].UplinkBytes != 500 || got[0].DownlinkBytes != 600 {
		t.Fatalf("final reports %+v", got)
	}
	if _, ok := lab.store.FindByUPSEID(stored.UPSEID); ok {
		t.Fatal("session kept after deletion")
	}
	counters := lab.server.Counters()
	if counters.UsageReportsImmediate != 2 || counters.UsageImmediateFailures != 1 {
		t.Fatalf("counters %+v", counters)
	}
}

func causeOf(t *testing.T, response *pfcp.Message) uint8 {
	t.Helper()
	ie, ok := response.Find(pfcp.IECause)
	if !ok || len(ie.Value) != 1 {
		t.Fatalf("response without cause: %+v", response)
	}
	return ie.Value[0]
}
