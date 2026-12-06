package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDrainedIPv6ControlDirectory(t *testing.T) {
	t.Run("IPv4-S11-IPv6-S5", func(t *testing.T) { testSGWCControlHandoff(t, false) })
	t.Run("IPv6-S11-IPv6-S5", func(t *testing.T) { testSGWCControlHandoff(t, true) })
}

func testSGWCControlHandoff(t *testing.T, v6S11 bool) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	target, err := config.LoadSGWC("../../configs/gateway-lab/sgw-c.yaml")
	must(err)
	dest := filepath.Join(dir, "fallback")
	target.StateFile = filepath.Join(dest, "sgw.wal")
	src := target
	src.StateFile = filepath.Join(dir, "active.wal")
	src.S5Listen = "[fd20:5::1]:2123"
	src.S5Advertise = "fd20:5::1"
	src.PGWControl = "[fd20:5::2]:2123"
	src.PGWRestartNotification = true
	src.MMEDedicatedBearerDelete = true
	src.PathFailureReleaseAfter = "5m" // a predecessor without the key must still be a valid target
	src.IndirectForwarding = true
	src.ChangeNotification = true
	src.SuspendNotification = true
	src.TraceDirectory = "/var/lib/sgw-next/trace"
	src.FQCSID = true
	src.BearerResourceCommand = true
	src.OverloadControl = true
	src.RestoredStateAfter = "6h"
	if v6S11 {
		src.S11Listen = "[fd20:11::1]:2123"
		src.S11Advertise = "fd20:11::1"
		src.AllowedMME = []string{"fd20:11::2"}
	}
	id, err := sgwcStateIdentity(src)
	must(err)
	targetID, err := sgwcStateIdentity(target)
	must(err)
	limit := src.StateWALMaxBytes
	w, _, err := session.OpenWAL(src.StateFile, limit, id, 254)
	must(err)
	must(w.Start())
	_, err = controlstate.ResolveAdvertisedRecovery(src.StateFile+".recovery", true, 41)
	must(err)
	peer, err := recoverystate.Open(src.StateFile+".peers", 1<<20, sgwPeerIdentity(id))
	must(err)
	must(peer.Start())
	must(peer.Commit("s11|10.200.10.2:2123", 215))
	if v6S11 {
		must(peer.Commit("s11|[fd20:11::2]:2123", 215))
	}
	must(peer.Commit("s5|[fd20:5::2]:2123", 34))
	must(peer.Close())
	notice, err := recoverystate.OpenNotifications(src.StateFile+".prn", 1<<20, prnIdentity(id))
	must(err)
	must(notice.Start())
	n := recoverystate.Notification{PGW: netip.MustParseAddr("fd20:5::2"), Counter: 34, Active: true, MMEs: map[netip.Addr]recoverystate.Recipient{netip.MustParseAddr(src.AllowedMME[0]): {Sequence: 17, Recovery: 215, PDNs: 1}}}
	must(notice.Commit(n))
	must(notice.Close())
	// A real G6 journal retains the command high sequence independently of PRN.
	commandFile := src.StateFile + ".g6"
	appendCommand := func(pending bool) {
		t.Helper()
		j, e := controlstate.OpenReplay(controlstate.Config{Path: commandFile, Magic: "SGWCG6C1", Identity: id, MaxBytes: 32 << 20, MaxRecordBytes: 512}, func(uint64, []byte) error { return nil })
		must(e)
		must(j.Start())
		fence := map[string]any{"Peer": netip.AddrPortFrom(netip.MustParseAddr(src.AllowedMME[0]), 34212).String(), "Seq": 0x810abc, "Until": time.Now().UTC().Add(24 * time.Hour).Unix()}
		if pending {
			fence["Pending"] = map[string]any{"PDN": 17, "EBI": 7, "Access": 301, "Core": 302}
		}
		raw, e := json.Marshal(fence)
		must(e)
		must(j.Append(raw))
		must(j.Close())
	}
	appendCommand(false)
	usage, err := usagereport.OpenLedger(usagereport.LedgerConfig{Path: src.StateFile + ".usage", Identity: controlstate.RoleIdentity(id, "sgwc-pfcp-usage-v1"), MaxBytes: limit})
	must(err)
	must(usage.Close())
	st := session.NewStoreWithPersister(10, w)
	a, err := st.Create(session.Session{SubscriberKey: "test-owner", APN: "internet", State: session.StateActive, MMEControl: session.FTEID{TEID: 4, IP: netip.MustParseAddr(src.AllowedMME[0])}, S11Control: session.FTEID{TEID: 5, IP: netip.MustParseAddr(src.S11Advertise)}, S5Control: session.FTEID{TEID: 10, IP: netip.MustParseAddr("fd20:5::1")}, PGWControl: session.FTEID{TEID: 11, IP: netip.MustParseAddr("fd20:5::2")}, PFCPControlSEID: 23, PFCPUserSEID: 24, Bearers: map[uint8]session.Bearer{5: {EBI: 5, QCI: 9, Default: true}}})
	must(err)
	refuse := func() {
		t.Helper()
		if e := exportSGWControl(src, target, dest); e == nil {
			t.Fatal("incomplete handoff admitted")
		}
		if _, e := os.Lstat(dest); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("published a failed group")
		}
	}
	refuse()
	must(w.Close())
	refuse()
	w, live, err := session.OpenWAL(src.StateFile, limit, id, 254)
	must(err)
	if len(live) != 1 || live[0].S5Control != a.S5Control {
		t.Fatal("did not warm-recover S5 IPv6 owner")
	}
	must(w.Start())
	st = session.NewStoreWithPersister(10, w)
	must(st.Restore(live))
	must(st.Delete(a.ID, a.Revision))
	must(w.Close())
	refuse() // all sessions drained, but the independently journaled PRN still owns its ACK
	notice, err = recoverystate.OpenNotifications(src.StateFile+".prn", 1<<20, prnIdentity(id))
	must(err)
	must(notice.Start())
	n.Active = false
	n.MMEs = nil
	must(notice.Commit(n))
	must(notice.Close())
	appendCommand(true)
	refuse() // all PDNs/PRN drained, but S11 still has an unresolved G6 obligation
	appendCommand(false)
	must(os.WriteFile(src.StateFile+".unknown", []byte("fixture"), 0600))
	refuse()
	must(os.Remove(src.StateFile + ".unknown"))
	src.HSSSubscribedAPNAMBR = true
	refuse() // an enabled feature must present its complete .g5/.g5.lock pair
	g5Path := src.StateFile + ".g5"
	j, err := controlstate.OpenReplay(controlstate.Config{Path: g5Path, Magic: "SGWCG5C1", Identity: controlstate.RoleIdentity(id, "sgwc-subscribed-apn-ambr-g5-v1"), MaxBytes: 48 << 20, MaxRecordBytes: 6 << 10}, func(uint64, []byte) error { return nil })
	must(err)
	must(j.Start())
	refuse() // a running journal must keep the stopped converter out
	must(j.Close())
	original, err := os.ReadFile(src.StateFile)
	must(err)
	must(exportSGWControl(src, target, dest))
	after, err := os.ReadFile(src.StateFile)
	must(err)
	if !bytes.Equal(original, after) {
		t.Fatal("changed source WAL")
	}
	must(gateway.CheckG5Rollback(target.StateFile+".g5", targetID))
	if err := gateway.CheckG5Rollback(target.StateFile+".g5", id); err == nil {
		t.Fatal("original identity opened exported G5 state")
	}
	adv, err := os.ReadFile(target.StateFile + ".recovery")
	must(err)
	if string(adv) != "41\n" {
		t.Fatal("lost advertised epoch")
	}
	copy, remaining, err := session.OpenWAL(target.StateFile, limit, targetID, 254)
	must(err)
	if len(remaining) != 0 || copy.RecoveryCounter() != 0 {
		t.Fatal("lost uint8 wrap or retained retired session")
	}
	must(copy.Close())
	peer, err = recoverystate.Open(target.StateFile+".peers", 1<<20, sgwPeerIdentity(targetID))
	must(err)
	epochs := peer.Snapshot()
	must(peer.Close())
	if len(epochs) != 1 || epochs["s11|10.200.10.2:2123"] != 215 {
		t.Fatal("wrong surviving peer history")
	}
	must(recoverystate.CheckNotificationRollback(target.StateFile+".prn", 1<<20, prnIdentity(targetID)))
	if err := exportSGWControl(src, target, dest); err == nil {
		t.Fatal("overwrote existing output")
	}
}
