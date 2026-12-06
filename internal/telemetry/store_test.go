package telemetry

import (
	"encoding/json"
	"testing"
)

func TestStoreReturnsIndependentSnapshot(t *testing.T) {
	store := NewStore(Snapshot{SGWC: SGWC{Peers: []Peer{{Name: "mme-a"}}}})
	first := store.Snapshot()
	first.SGWC.Peers[0].Name = "mutated"

	second := store.Snapshot()
	if second.SGWC.Peers[0].Name != "mme-a" {
		t.Fatalf("store snapshot was mutated through returned value: %q", second.SGWC.Peers[0].Name)
	}
}

func TestPagingObservationIsOptionalAndCopied(t *testing.T) {
	var old SGWU
	if err := json.Unmarshal([]byte(`{"downlinkReports":5}`), &old); err != nil || old.PagingReports != nil {
		t.Fatalf("old sample presence %v, error %v", old.PagingReports, err)
	}
	for _, tc := range []struct {
		sgwu    SGWU
		present bool
	}{
		{old, false}, {SGWU{PagingReports: &PagingReports{}}, true},
	} {
		data, err := json.Marshal(tc.sgwu)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"deferredPaging", "reportCapacityRefusals", "reportDatagrams", "reportsAcknowledged"} {
			if _, ok := fields[key]; ok != tc.present {
				t.Fatalf("%s present=%v, want %v", key, ok, tc.present)
			}
		}
		var roundtrip SGWU
		if err = json.Unmarshal(data, &roundtrip); err != nil || (roundtrip.PagingReports != nil) != tc.present {
			t.Fatalf("decoded presence=%v err=%v", roundtrip.PagingReports != nil, err)
		}
	}
	source := Snapshot{SGWU: SGWU{PagingReports: &PagingReports{ReportDatagrams: 42}}}
	store := NewStore(source)
	source.SGWU.ReportDatagrams++
	store.Snapshot().SGWU.PagingReports.ReportDatagrams++
	if store.Snapshot().SGWU.ReportDatagrams != 42 {
		t.Fatal("snapshot shared its measurement pointer")
	}
}
