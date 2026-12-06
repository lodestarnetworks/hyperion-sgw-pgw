package main

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/peerstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestDrainedIPv6ControlDirectory(t *testing.T) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	dest := filepath.Join(dir, "fallback")
	target, err := config.LoadPGWC("../../configs/gateway-lab/pgw-c.yaml")
	must(err)
	target.StateFile = filepath.Join(dest, "pgw.wal")
	target.DurableChargingIDs = true
	target.Gx = &config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.2:3868"}
	src := target
	src.PoolOwnership = &config.PoolOwnership{Site: "west", PGW: "anchor", Inventory: "allocations.yaml"}
	policy := *src.Gx
	policy.ChargingAddress = "fd55::17"
	policy.ReportBearerLoss = true
	policy.SendInitialEUTRANLocation = true
	src.Gx = &policy
	src.MMEDedicatedBearerDelete = true
	src.PathFailureReleaseAfter = "5m" // a predecessor without the key must still be a valid target
	src.SuspendNotification = true
	src.TraceDirectory = "/var/lib/pgw-next/trace"
	src.FQCSID = true
	src.BearerResourceCommand = true
	src.RestoredStateAfter = "6h"
	src.PCSCFRestoration = true
	src.StateFile = filepath.Join(dir, "active.wal")
	src.S5Listen = "[fd20:5::2]:2123"
	src.S5Advertise = "fd20:5::2"
	src.AllowedSGW = []string{"fd20:5::1"}
	id, err := pgwcStateIdentity(src)
	must(err)
	targetID, err := pgwcStateIdentity(target)
	must(err)
	limit := src.StateWALMaxBytes
	w, _, err := session.OpenWAL(src.StateFile, limit, id, 17)
	must(err)
	must(w.Start())
	_, err = controlstate.ResolveAdvertisedRecovery(src.StateFile+".recovery", true, 92)
	must(err)
	v4, v6 := netip.MustParseAddr("10.200.20.1"), netip.MustParseAddr("fd20:5::1")
	peers, err := peerstate.Open(src.StateFile+".s5-peers", 1<<20, peerstate.Identity(id))
	must(err)
	must(peers.Start())
	must(peers.Commit(v4, peerstate.Epoch{Counter: 120}))
	must(peers.Commit(v6, peerstate.Epoch{Counter: 45, Marking: true}))
	must(peers.Close())
	must(charging.Provision(src.StateFile+".charging", id))
	alloc, err := charging.Open(src.StateFile+".charging", id, nil)
	must(err)
	used, err := alloc.Allocate()
	must(err)
	must(alloc.Close())
	g, err := gx.Open(*src.Gx, src.StateFile+".gx", limit, 100, id, nil)
	must(err)
	must(g.Close())
	usage, err := usagereport.OpenLedger(usagereport.LedgerConfig{Path: src.StateFile + ".usage", Identity: controlstate.RoleIdentity(id, "pgwc-pfcp-usage-v1"), MaxBytes: limit})
	must(err)
	must(usage.Close())
	s := session.NewStoreWithPersister(10, w)
	row, err := s.Create(session.Session{SubscriberKey: "test-owner", APN: "lodestartest", State: session.StateActive, EBI: 5, QCI: 9, ARP: 8, ChargingID: used, UEIPv4: netip.MustParseAddr("10.90.0.11"), PGWControl: session.FTEID{TEID: 5, IP: netip.MustParseAddr("fd20:5::2")}, SGWControl: session.FTEID{TEID: 6, IP: v6}, PGWUser: session.FTEID{TEID: 7, IP: netip.MustParseAddr("10.200.50.2")}, SGWUser: session.FTEID{TEID: 8, IP: netip.MustParseAddr("10.200.50.1")}, PFCPControlSEID: 9, PFCPUserSEID: 10})
	must(err)
	refuse := func() {
		t.Helper()
		if e := exportPGWControl(src, target, dest); e == nil {
			t.Fatal("incomplete rollback accepted")
		}
		if _, e := os.Lstat(dest); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("published a failed group")
		}
	}
	must(w.Close())
	refuse()
	w, live, err := session.OpenWAL(src.StateFile, limit, id, 17)
	must(err)
	if len(live) != 1 || live[0].SGWControl.IP != v6 {
		t.Fatal("lost v6 S5 owner")
	}
	must(w.Start())
	s = session.NewStoreWithPersister(10, w)
	must(s.Restore(live))
	must(s.Delete(row.ID, row.Revision))
	must(w.Close())
	refuse()
	peers, err = peerstate.Open(src.StateFile+".s5-peers", 1<<20, peerstate.Identity(id))
	must(err)
	must(peers.Start())
	must(peers.Commit(v6, peerstate.Epoch{Counter: 45}))
	must(peers.Close())
	other := target
	other.SubscriberSalt = "unrelated-owner"
	if err = exportPGWControl(src, other, dest); err == nil {
		t.Fatal("rebound unrelated owner")
	}
	other = target
	otherPolicy := *other.Gx
	otherPolicy.PeerHost = "unrelated.example"
	other.Gx = &otherPolicy
	if err = exportPGWControl(src, other, dest); err == nil {
		t.Fatal("rebound unrelated PCRF")
	}
	must(exportPGWControl(src, target, dest))
	copy, left, err := session.OpenWAL(target.StateFile, limit, targetID, 17)
	must(err)
	if len(left) != 0 || copy.RecoveryCounter() != 19 {
		t.Fatal("lost local boot counter")
	}
	must(copy.Close())
	adv, err := os.ReadFile(target.StateFile + ".recovery")
	must(err)
	if string(adv) != "92\n" {
		t.Fatal("lost actual advertised epoch")
	}
	peers, err = peerstate.Open(target.StateFile+".s5-peers", 1<<20, peerstate.Identity(targetID))
	must(err)
	epochs := peers.Snapshot()
	must(peers.Close())
	if len(epochs) != 1 || epochs[v4].Counter != 120 {
		t.Fatal("lost IPv4 SGW epoch")
	}
	alloc, err = charging.Open(target.StateFile+".charging", targetID, nil)
	must(err)
	next, err := alloc.Allocate()
	must(err)
	if next <= used {
		t.Fatal("reused charging ID")
	}
	must(alloc.Close())
}
