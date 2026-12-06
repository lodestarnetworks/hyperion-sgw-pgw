package pfcp

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestNodePathReportWireAndGroups(t *testing.T) {
	node := netip.MustParseAddr("fd00::2")
	failed := netip.MustParseAddr("192.0.2.41")
	restored := netip.MustParseAddr("2001:db8::1")
	f, err := PathReportIEs(node, failed, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f[2].Value, []byte{0, 103, 0, 5, 2, 192, 0, 2, 41}) || f[2].Type != 102 || f[1].Type != 101 || f[1].Value[0] != 1 {
		t.Fatal("incorrect failure report wire")
	}
	r, err := PathReportIEs(node, restored, true)
	if err != nil {
		t.Fatal(err)
	}
	if r[2].Type != 187 || r[1].Value[0] != 2 || !bytes.Equal(r[2].Value, append([]byte{0, 103, 0, 17, 1}, restored.AsSlice()...)) {
		t.Fatal("incorrect recovery report wire")
	}
	n, p, up, err := ParsePathReport(r)
	if err != nil || n != node || p != restored || !up {
		t.Fatal("one-peer decode")
	}
	f[1].Value[0] = 3
	f = append(f, r[2])
	multi, err := DecodeNodePathReport(f)
	if err != nil || len(multi.Failed) != 1 || len(multi.Recovered) != 1 || multi.Failed[0] != failed || multi.Recovered[0] != restored {
		t.Fatal("combined path report", err)
	}
	f[3].Value = f[2].Value
	if _, err = DecodeNodePathReport(f); err == nil {
		t.Fatal("contradictory report accepted")
	}
}
