package config

import (
	"net/netip"
	"testing"
)

func TestMMEARPPeers(t *testing.T) {
	const legacy, standard = "10.77.6.1", "10.77.6.2"
	cfg := SGWC{AllowedMME: []string{legacy, standard}}
	if list, err := cfg.InvertedMMEARPPeers(); len(list) != 0 || err != nil {
		t.Fatalf("omitted: %v %v", list, err)
	}
	cfg.MMEARPPreemptionEncoding = map[string]string{legacy: "legacy", standard: "3gpp"}
	// An unset process encoding is 3gpp, so the legacy MME is
	// the one whose S11 bits are inverted.
	for _, tc := range []struct{ process, peer string }{{"", legacy}, {"legacy", standard}, {"3gpp", legacy}} {
		cfg.ARPPreemptionEncoding = tc.process
		list, err := cfg.InvertedMMEARPPeers()
		if err != nil || len(list) != 1 || list[0] != netip.MustParseAddr(tc.peer) {
			t.Fatalf("%q: %v %v", tc.process, list, err)
		}
	}
	for _, tc := range []struct{ ip, value string }{{legacy, ""}, {legacy, "standard"}, {"10.77.6.3", "3gpp"}, {"::ffff:10.77.6.2", "legacy"}, {"", "3gpp"}} {
		cfg.MMEARPPreemptionEncoding = map[string]string{tc.ip: tc.value}
		if _, err := cfg.InvertedMMEARPPeers(); err == nil {
			t.Fatalf("accepted %q=%q", tc.ip, tc.value)
		}
	}
}
