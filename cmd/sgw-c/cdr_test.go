package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/cdr"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// TS 32.251 clause 5.1.2.2.2: the SGW-C writes an SGW-CDR per PDN connection
// with the SGW-U's usage; a change of the default bearer's QoS closes a
// container, and removing the PDN from the session store, by whatever
// procedure, closes the record.
func TestSGWRecordsFollowTheSessionStore(t *testing.T) {
	for _, tc := range []struct {
		name      string
		release   func(*session.Store, uint64, uint64) error
		wantCause int
	}{
		{"normal", (*session.Store).Delete, cdr.CauseNormalRelease},
		{"lost user plane", (*session.Store).DeleteAfterUserPlaneLoss, cdr.CauseAbnormalRelease},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSGWRecordClosure(t, tc.release, tc.wantCause) })
	}
}

func checkSGWRecordClosure(t *testing.T, release func(*session.Store, uint64, uint64) error, wantCause int) {
	t.Helper()
	dir := t.TempDir()
	files := filepath.Join(dir, "cdr")
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	value := config.SGWC{S5Advertise: "10.0.0.1", StateFile: filepath.Join(dir, "sgw-c.wal"), StateWALMaxBytes: 1 << 20,
		CDR: &config.CDR{Directory: files, NodeID: "sgwc1"}}
	records, err := openSGWRecords(value, []byte("sgw-c-test"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer records.recorder.Close()
	store := session.NewStoreWithPersister(16, recordingPersister{records: records})
	stop := records.start(context.Background(), nil)
	defer stop()

	created, err := store.Create(session.Session{
		SubscriberKey: "salted", APN: "internet", PDNType: 1, State: session.StateActive,
		MMEControl:      session.FTEID{TEID: 1, IP: netip.MustParseAddr("10.0.0.9")},
		S11Control:      session.FTEID{TEID: 2, IP: netip.MustParseAddr("10.0.0.1")},
		S5Control:       session.FTEID{TEID: 3, IP: netip.MustParseAddr("10.0.0.1")},
		PGWControl:      session.FTEID{TEID: 4, IP: netip.MustParseAddr("10.0.0.2")},
		PFCPControlSEID: 0x77, PFCPUserSEID: 0x78,
		Bearers: map[uint8]session.Bearer{5: {EBI: 5, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
			SGWUAccess: session.FTEID{TEID: 5, IP: netip.MustParseAddr("10.0.0.3")},
			SGWUCore:   session.FTEID{TEID: 6, IP: netip.MustParseAddr("10.0.0.4")},
			PGWUser:    session.FTEID{TEID: 7, IP: netip.MustParseAddr("10.0.0.5")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	records.PDNStarted(gateway.PDNCharging{CPSEID: 0x77, ChargingID: 42, APN: "internet", PDNType: 1, SubscriberKey: "salted",
		IPv4: netip.MustParseAddr("10.45.0.2"), SGW: netip.MustParseAddr("10.0.0.1"), MME: netip.MustParseAddr("10.0.0.9"),
		PGW: netip.MustParseAddr("10.0.0.2"), RAT: 6, QCI: 9, ARP: 8, Started: time.Now()}, identity.Identities{IMSI: "001010123456789"})
	records.usage(0x77, []usagereport.Report{{URRID: 1, UplinkBytes: 100, DownlinkBytes: 200}})
	updated, err := store.Update(created.ID, created.Revision, func(next *session.Session) error {
		bearer := next.Bearers[5]
		bearer.QCI = 6
		next.Bearers[5] = bearer
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return records.recorder.Stats().Containers == 1 })
	records.usage(0x77, []usagereport.Report{{URRID: 1, UplinkBytes: 7}})
	if err := release(store, updated.ID, updated.Revision); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return records.recorder.Stats().Records == 1 })
	stop()
	if err := records.recorder.Close(); err != nil {
		t.Fatal(err)
	}
	names, _ := filepath.Glob(filepath.Join(files, "sgwc1_-_*"))
	var got []cdr.Record
	for _, name := range names {
		if strings.HasSuffix(name, ".open") {
			continue
		}
		file, err := cdr.Read(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range file.Records {
			record, err := cdr.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, record)
		}
	}
	if len(got) != 1 {
		t.Fatalf("records %d", len(got))
	}
	record := got[0]
	if record.Kind != cdr.SGWRecord || record.CauseForClosing != wantCause || record.ChargingID != 42 || record.PGWAddressUsed != netip.MustParseAddr("10.0.0.2") ||
		record.IMSI != "" || len(record.Containers) != 2 || record.Containers[0].Condition != cdr.ChangeQoS ||
		record.Containers[0].Uplink != 100 || record.Containers[1].Uplink != 7 || record.Containers[1].QoS == nil || record.Containers[1].QoS.QCI != 6 {
		t.Fatalf("record %+v", record)
	}
	if stats := records.cdrStats(); stats.Records != 1 || stats.UsageQueryFailures != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

func waitUntil(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
