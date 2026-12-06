package tracing

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A trace file is private to the gateway user and holds no subscriber
// identity, even when the traced message carries one.
func TestRecorderWritesPrivateRecordsWithoutIdentities(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trace")
	r, err := NewRecorder(dir, "sgw")
	if err != nil {
		t.Fatal(err)
	}
	imsi, _ := gtpv2.NewIMSIIE("001010123456789")
	reference := [6]byte{0x00, 0xf1, 0x10, 0, 0, 0x2a}
	request := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest, TEID: 7, SequenceNumber: 9}, IEs: []gtpv2.IE{imsi}}
	r.Message(reference, "S11", "received", request)
	r.Message(reference, "S11", "sent", gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse, TEID: 5, SequenceNumber: 9}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}})
	r.End(reference)
	name := filepath.Join(dir, "00f11000002a-sgw.jsonl")
	info, err := os.Stat(name)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("trace file %v %v", info, err)
	}
	if dirInfo, _ := os.Stat(dir); dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("trace directory mode %v", dirInfo.Mode().Perm())
	}
	raw, _ := os.ReadFile(name)
	if lines := strings.Count(string(raw), "\n"); lines != 2 || !bytes.Contains(raw, []byte(`"cause":16`)) || bytes.Contains(raw, []byte("0123456789")) || bytes.Contains(raw, imsi.Value) {
		t.Fatalf("trace file content %s", raw)
	}
	if records, failures := r.Counters(); records != 2 || failures != 0 {
		t.Fatalf("counters %d %d", records, failures)
	}
}
