package session

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestSubscribedRateStoppedRollback(t *testing.T) {
	dir := t.TempDir()
	path, output := filepath.Join(dir, "original"), filepath.Join(dir, "legacy")
	identity := []byte("subscribed-rate-history")
	const limit = 1 << 20
	open := func() (*WAL, *Store) {
		t.Helper()
		w, rows, err := OpenWAL(path, limit, identity, 8)
		if err != nil {
			t.Fatal(err)
		}
		if err = w.Start(); err != nil {
			t.Fatal(err)
		}
		store := NewStoreWithPersister(10, w)
		if err = store.Restore(rows); err != nil {
			t.Fatal(err)
		}
		return w, store
	}
	w, store := open()
	row := testSession(5)
	row.SGWCommandSender = gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, row.SGWControl.TEID, row.SGWControl.IP)
	row.APNAMBRUplinkBPS, row.APNAMBRDownlinkBPS = 256000, 512000
	row.ChargingID = 72
	now := time.Now().UTC()
	c := SubscribedRateCommand{Peer: netip.AddrPortFrom(row.SGWControl.IP, 2123), Sequence: 0x800012, CreatedAt: now.Add(-20 * time.Minute), Until: now.Add(5 * time.Minute), RetainedUL: 256000, RetainedDL: 512000, RequestedUL: 128000, RequestedDL: 256000, Phase: RateAuthorize}
	row.RateCommand = &c
	row, err := store.Create(row)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = WritePreSubscribedRateWAL(path, output, limit, identity); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatal("accepted an open writer", err)
	}
	w.Close()
	if _, err = WritePreSubscribedRateWAL(path, output, limit, identity); err == nil {
		t.Fatal("accepted pending authorization")
	}
	w, store = open()
	c.Phase, c.GrantedUL, c.GrantedDL = RateFinished, 128000, 256000
	row, err = store.Update(row.ID, row.Revision, func(s *Session) error {
		s.APNAMBRUplinkBPS, s.APNAMBRDownlinkBPS = c.GrantedUL, c.GrantedDL
		s.RateCommand = nil
		s.RecentRateCommands = []SubscribedRateCommand{c}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err = WritePreSubscribedRateWAL(path, output, limit, identity); err == nil {
		t.Fatal("exported a live duplicate receipt")
	}
	w, store = open()
	row, err = store.Update(row.ID, row.Revision, func(s *Session) error { s.RecentRateCommands[0].Until = now.Add(-time.Minute); return nil })
	if err != nil {
		t.Fatal(err)
	}
	records := w.Stats().Records
	w.Close()
	original, _, err := OpenWAL(path, limit, identity, 0)
	if err != nil {
		t.Fatal(err)
	}
	epoch := original.RecoveryCounter()
	original.Close()
	if n, err := WritePreSubscribedRateWAL(path, output, limit, identity); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	dest, live, err := OpenWAL(output, limit, identity, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	if len(live) != 1 || live[0].RateCommand != nil || len(live[0].RecentRateCommands) != 0 || live[0].SGWCommandSender != row.SGWCommandSender || live[0].ChargingID != 72 || live[0].APNAMBRUplinkBPS != 128000 || live[0].APNAMBRDownlinkBPS != 256000 || live[0].UEIPv4 != row.UEIPv4 || live[0].Revision != row.Revision || dest.RecoveryCounter() != epoch || dest.Stats().Records != records {
		t.Fatal("lost retained PDN, epoch, grant or history")
	}
}
