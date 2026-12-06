package rules

import (
	"net/netip"
	"testing"
)

// The remote index names the session for any SGW-U tunnel it forwards to and
// follows Update (a moved SGW tunnel) and Delete.
func TestLookupRemoteFollowsSGWTunnels(t *testing.T) {
	store := NewStore()
	session := testSession(1)
	session.DedicatedBearers = []Bearer{testDedicatedBearer(1, 10)}
	created, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	for _, remote := range []Tunnel{session.Remote, session.DedicatedBearers[0].Remote} {
		if upSEID, ok := store.LookupRemote(remote); !ok || upSEID != created.UPSEID {
			t.Fatalf("remote %+v -> %d ok=%v", remote, upSEID, ok)
		}
	}
	mapped := Tunnel{TEID: session.Remote.TEID, IP: netip.MustParseAddr("::ffff:10.200.0.10")}
	if _, ok := store.LookupRemote(mapped); !ok {
		t.Fatal("IPv4-mapped address not matched")
	}
	if _, ok := store.LookupRemote(Tunnel{TEID: session.Remote.TEID + 99, IP: session.Remote.IP}); ok {
		t.Fatal("unknown tunnel matched")
	}
	moved := Tunnel{TEID: 0x7777, IP: netip.MustParseAddr("10.200.0.11")}
	updated, err := store.Update(created.UPSEID, created.Revision, func(candidate *Session) error {
		candidate.Remote = moved
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupRemote(session.Remote); ok {
		t.Fatal("old SGW tunnel still indexed after the update")
	}
	if upSEID, ok := store.LookupRemote(moved); !ok || upSEID != created.UPSEID {
		t.Fatalf("moved tunnel -> %d ok=%v", upSEID, ok)
	}
	if err := store.Delete(updated.UPSEID, updated.Revision); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupRemote(moved); ok {
		t.Fatal("deleted session still indexed")
	}
}
