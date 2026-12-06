package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// rollback: the journal says which SGW-U each PDN connection is
// on; any PDN off the primary SGW-U blocks a rollback or an SGW-U removal.
func TestUserPlaneRollbackCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	v, err := config.LoadSGWC("../../configs/gateway-lab/sgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	v.StateFile = filepath.Join(dir, "sgw.wal")
	v.AdditionalUserPlanes = []config.SGWCUserPlane{{SGWCUserPlaneSelection: config.SGWCUserPlaneSelection{Name: "edge-b"},
		PFCPRemote: "10.200.30.3:8805", AccessIP: "10.200.40.2", CoreIP: "10.200.50.2"}}
	id, err := sgwcStateIdentity(v)
	if err != nil {
		t.Fatal(err)
	}
	write := func(accessIPs ...string) {
		t.Helper()
		os.Remove(v.StateFile)
		wal, _, err := session.OpenWAL(v.StateFile, v.StateWALMaxBytes, id, 9)
		if err != nil {
			t.Fatal(err)
		}
		if err := wal.Start(); err != nil {
			t.Fatal(err)
		}
		store := session.NewStoreWithPersister(10, wal)
		for i, access := range accessIPs {
			n := uint32(i + 1)
			_, err := store.Create(session.Session{
				SubscriberKey: "k" + string(rune('a'+i)), APN: "internet", State: session.StateActive, PDNType: 1,
				MMEControl:      session.FTEID{TEID: 100 + n, IP: netip.MustParseAddr("10.200.10.2")},
				S11Control:      session.FTEID{TEID: 200 + n, IP: netip.MustParseAddr("10.200.10.1")},
				S5Control:       session.FTEID{TEID: 300 + n, IP: netip.MustParseAddr("10.200.20.1")},
				PGWControl:      session.FTEID{TEID: 400 + n, IP: netip.MustParseAddr("10.200.20.2")},
				PFCPControlSEID: uint64(500 + n), PFCPUserSEID: uint64(600 + n),
				Bearers: map[uint8]session.Bearer{5: {EBI: 5, Default: true, QCI: 9, ARP: 8,
					SGWUAccess: session.FTEID{TEID: 700 + n, IP: netip.MustParseAddr(access)},
					SGWUCore:   session.FTEID{TEID: 800 + n, IP: netip.MustParseAddr("10.200.50.1")},
					PGWUser:    session.FTEID{TEID: 900 + n, IP: netip.MustParseAddr("10.200.50.9")}}},
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := wal.Close(); err != nil {
			t.Fatal(err)
		}
	}
	write("10.200.40.1", "10.200.40.1")
	lines, err := userPlaneRollbackCounts(v)
	if err != nil || strings.Join(lines, ";") != "user_plane=primary pdn_connections=2" {
		t.Fatalf("all on the primary: %q %v", lines, err)
	}
	write("10.200.40.1", "10.200.40.2", "10.200.40.7")
	lines, err = userPlaneRollbackCounts(v)
	if err == nil || strings.Join(lines, ";") != "user_plane=edge-b pdn_connections=1;user_plane=primary pdn_connections=1;user_plane=unknown pdn_connections=1" {
		t.Fatalf("PDNs off the primary: %q %v", lines, err)
	}
}
