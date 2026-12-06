package cdr

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var opened = time.Date(2026, 12, 2, 10, 30, 15, 0, time.UTC)

func pgwRecord() Record {
	return Record{
		Kind: PGWRecord, SubscriberKey: "salted-key", GatewayAddress: netip.MustParseAddr("10.0.0.2"), ChargingID: 0x01020304,
		ServingNodes: []netip.Addr{netip.MustParseAddr("10.0.0.1")}, APN: "internet", PDNType: 3,
		ServedIPv4: netip.MustParseAddr("10.45.0.2"), ServedIPv6: netip.MustParsePrefix("2001:db8:1:2::/64"), DynamicAddress: true,
		Containers: []Container{
			{Uplink: 1000, Downlink: 5000, Condition: ChangeQoS, ChangeTime: opened.Add(time.Minute), QoS: &QoS{QCI: 9, ARP: 8, APNAMBRUplinkBPS: 50_000_000, APNAMBRDownlinkBPS: 100_000_000}},
			{Uplink: 1 << 33, Downlink: 7, Condition: ChangeRecordClosure, ChangeTime: opened.Add(time.Hour), RAT: 6},
		},
		OpeningTime: opened, Duration: time.Hour, CauseForClosing: CauseNormalRelease, NodeID: "pgwc1", LocalSequence: 42,
		ChargingCharacteristics: [2]byte{0x08, 0x00}, SelectionMode: 3, RAT: 6, TimeZone: []byte{0x40, 0},
		PDNChargingID: 0x01020304, StartTime: opened, StopTime: opened.Add(time.Hour), GatewayPLMN: []byte{0x00, 0xf1, 0x10},
	}
}

// TS 32.298: a PGW-CDR and an SGW-CDR survive an encode/decode round trip.
func TestRecordRoundTrip(t *testing.T) {
	pgw := pgwRecord()
	raw, err := pgw.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// pGWRecord [79] is a constructed context tag in the high-tag form;
	// recordType [0] 85 and p-GWAddress [4] { iPBinV4Address [0] } follow.
	if !bytes.HasPrefix(raw, []byte{0xbf, 0x4f}) || !bytes.Contains(raw, []byte{0x80, 0x01, 0x55}) || !bytes.Contains(raw, []byte{0xa4, 0x06, 0x80, 0x04, 10, 0, 0, 2}) {
		t.Fatalf("encoding %x", raw[:24])
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	decoded.OpeningTime, decoded.StartTime, decoded.StopTime = decoded.OpeningTime.UTC(), decoded.StartTime.UTC(), decoded.StopTime.UTC()
	for index := range decoded.Containers {
		decoded.Containers[index].ChangeTime = decoded.Containers[index].ChangeTime.UTC()
	}
	if !reflect.DeepEqual(decoded, pgw) {
		t.Fatalf("PGW-CDR round trip\n got %+v\nwant %+v", decoded, pgw)
	}
	if bytes.Contains(raw, []byte("001010")) {
		t.Fatal("a pseudonymous record carries IMSI digits")
	}

	sgw := Record{Kind: SGWRecord, IMSI: "001010123456789", MSISDN: "447700900123", IMEISV: "3534490201234567",
		GatewayAddress: netip.MustParseAddr("10.0.0.1"), ChargingID: 9, ServingNodes: []netip.Addr{netip.MustParseAddr("10.0.0.9")},
		APN: "ims", PDNType: 2, ServedIPv6: netip.MustParsePrefix("2001:db8::/64"), OpeningTime: opened, Duration: 90 * time.Second,
		CauseForClosing: CauseVolumeLimit, RecordSequence: 2, LocalSequence: 7, ServingNodeIsMME: true,
		PGWAddressUsed: netip.MustParseAddr("10.0.0.2"), PDNChargingID: 9, UserLocation: []byte{0x18, 1, 2, 3},
		Containers: []Container{{Uplink: 1, Downlink: 2, Condition: ChangeUserLocation, ChangeTime: opened.Add(time.Second), UserLocation: []byte{0x18, 1}}}}
	raw, err = sgw.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte{0xbf, 0x4e}) {
		t.Fatalf("sGWRecord tag %x", raw[:2])
	}
	back, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	back.OpeningTime = back.OpeningTime.UTC()
	back.Containers[0].ChangeTime = back.Containers[0].ChangeTime.UTC()
	if !reflect.DeepEqual(back, sgw) {
		t.Fatalf("SGW-CDR round trip\n got %+v\nwant %+v", back, sgw)
	}
	if _, err := (Record{Kind: PGWRecord}).Encode(); err == nil {
		t.Fatal("encoded a record without gateway address")
	}
}

func TestTimeStampAndTBCD(t *testing.T) {
	stamp := TimeStamp(time.Date(2026, 12, 2, 13, 4, 5, 0, time.FixedZone("", -5*3600-30*60)))
	if !bytes.Equal(stamp, []byte{0x26, 0x12, 0x02, 0x13, 0x04, 0x05, '-', 0x05, 0x30}) {
		t.Fatalf("TimeStamp %x", stamp)
	}
	back, err := ParseTimeStamp(stamp)
	if err != nil || back.Unix() != time.Date(2026, 12, 2, 18, 34, 5, 0, time.UTC).Unix() {
		t.Fatalf("parsed %v %v", back, err)
	}
	tbcd, err := TBCD("00101234")
	if err != nil || !bytes.Equal(tbcd, []byte{0x00, 0x01, 0x21, 0x43}) || ParseTBCD(tbcd) != "00101234" {
		t.Fatalf("TBCD %x %v", tbcd, err)
	}
	odd, _ := TBCD("123")
	if !bytes.Equal(odd, []byte{0x21, 0xf3}) || ParseTBCD(odd) != "123" {
		t.Fatalf("odd TBCD %x", odd)
	}
	if _, err := TBCD("12a"); err == nil {
		t.Fatal("TBCD accepted a letter")
	}
}

// TS 32.297: files of BER CDRs with a file header and per-CDR headers, rotated
// at a size limit, mode 0600, and an open file completed after a crash.
func TestFilesRotateAndRecover(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clock := opened
	cfg := FileConfig{Directory: dir, NodeID: "pgwc1", Node: netip.MustParseAddr("10.0.0.2"), MaxBytes: 400, Now: func() time.Time { return clock }}
	writer, err := OpenWriter(cfg, 1)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := pgwRecord().Encode()
	for range 3 {
		if err := writer.Append([][]byte{record}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(names) != 3 || writer.NextSequence() != 4 {
		t.Fatalf("files %v next %d", names, writer.NextSequence())
	}
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0o600 || !strings.HasPrefix(filepath.Base(name), "pgwc1_-_000000000") {
			t.Fatalf("file %s mode %v %v", name, info.Mode(), err)
		}
		f, err := Read(name)
		if err != nil || f.Count != 1 || f.Closure != ClosureSizeLimit && f.Closure != ClosureNormal || f.Node != netip.MustParseAddr("10.0.0.2") {
			t.Fatalf("read %s: %+v %v", name, f, err)
		}
		if _, err := Decode(f.Records[0]); err != nil {
			t.Fatal(err)
		}
	}

	// Crash with an open file and a torn last CDR.
	writer, err = OpenWriter(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Append([][]byte{record}); err != nil {
		t.Fatal(err)
	}
	open, _ := filepath.Glob(filepath.Join(dir, "*.open"))
	if len(open) != 1 {
		t.Fatalf("open files %v", open)
	}
	file, _ := os.OpenFile(open[0], os.O_WRONLY|os.O_APPEND, 0)
	file.Write([]byte{0, 200, 0xe7, 0x27})
	file.Close()
	writer.mu.Lock()
	writer.file.Close()
	writer.file = nil
	writer.mu.Unlock()
	recovered, err := OpenWriter(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	final := strings.TrimSuffix(open[0], ".open")
	f, err := Read(final)
	if err != nil || f.Count != 1 || f.Closure != ClosureRecovered || f.Sequence != 4 || recovered.NextSequence() != 5 {
		t.Fatalf("recovered %+v %v next %d", f, err, recovered.NextSequence())
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWriter(cfg, 5); err == nil {
		t.Fatal("accepted a world-writable CDR directory")
	}
}
