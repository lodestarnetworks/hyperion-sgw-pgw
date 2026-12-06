package session

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestDeleteCommandWALRestartAndPredecessorExport(t *testing.T) {
	for _, s5 := range []string{"IPv4", "IPv6"} {
		for _, dynamic := range []bool{false, true} {
			name := s5 + "/" + map[bool]string{false: "static", true: "dynamic"}[dynamic]
			t.Run(name, func(t *testing.T) { testCommandExport(t, s5 == "IPv6", dynamic) })
		}
	}
}

func testCommandExport(t *testing.T, v6, dynamic bool) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "native"), filepath.Join(dir, "previous")
	const limit = 1 << 20
	identity := []byte("static-dedicated-command-qualification")
	w, _, err := OpenWAL(from, limit, identity, 43)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(5, w)
	s := testSession(42)
	project := WritePreCommandWAL
	if v6 {
		s.SGWControl.IP = netip.MustParseAddr("fd20:5::1")
		s.PGWControl.IP = netip.MustParseAddr("fd20:5::2")
		project = WriteIPv6PreCommandWAL
	}
	s.SGWCommandSender = gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s.SGWControl.TEID, s.SGWControl.IP)
	if v6 {
		s.SGWCommandSender.IPv4 = netip.MustParseAddr("192.0.2.22")
	} else {
		s.SGWCommandSender.IPv6 = netip.MustParseAddr("fd20:5::22")
	}
	s.ChargingID = 555
	b := testDedicatedBearer(6)
	b.ChargingID = 556
	b.PolicyID = "static-operator-rule"
	if dynamic {
		s.GxSessionID = "pcef.example;01234567890123456789012345678999"
		s.GxDefaultPreemption = DefaultPreemption{Recorded: true, Vulnerable: true}
		b.GxRuleName = []byte("original-managed-rule")
		b.PolicyID = GxRuleID(s.GxSessionID, b.GxRuleName)
	}
	s.DedicatedBearers = map[uint8]Bearer{6: b}
	live, err := store.Create(s)
	if err != nil {
		t.Fatal(err)
	}
	cmd := BearerCommand{Dynamic: dynamic, Peer: netip.AddrPortFrom(s.SGWControl.IP, 34245), Sequence: 0x800123, EBI: 6, UserTEID: b.PGWUser.TEID, Until: time.Now().UTC().Truncate(time.Millisecond).Add(2 * time.Minute)}
	live, err = store.Update(live.ID, live.Revision, func(row *Session) error { row.BearerCommand = &cmd; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = project(from, to, limit, identity); err == nil {
		t.Fatal("exported unresolved transaction")
	}
	w, restored, err := OpenWAL(from, limit, identity, 43)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != 1 || restored[0].SGWCommandSender != s.SGWCommandSender || restored[0].BearerCommand == nil || *restored[0].BearerCommand != cmd {
		t.Fatal("lost original transaction owner")
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	store = NewStoreWithPersister(5, w)
	if err = store.Restore(restored); err != nil {
		t.Fatal(err)
	}
	live, err = store.Update(live.ID, live.Revision, func(row *Session) error { row.BearerCommand.Confirmed = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	live, err = store.Update(live.ID, live.Revision, func(row *Session) error {
		delete(row.DedicatedBearers, 6)
		row.LastCommands = []BearerCommand{*row.BearerCommand}
		row.BearerCommand = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	count, counter := w.Stats().Records, w.RecoveryCounter()
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if v6 {
		for _, oldExport := range []func(string, string, int64, []byte) (int, error){WritePreCommandWAL, WritePreMarkerWAL, WriteLegacyChargingWAL} {
			if _, err := oldExport(from, to, limit, identity); err == nil {
				t.Fatal("IPv4-only reader admitted IPv6 journal")
			}
			if _, err := os.Stat(to); !os.IsNotExist(err) {
				t.Fatal("failed projection published destination")
			}
		}
	}
	if n, err := project(from, to, limit, identity); err != nil || n != 1 {
		t.Fatalf("rollback %d %v", n, err)
	}
	contents, err := os.ReadFile(to)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte("SGWCommandSender")) || bytes.Contains(contents, []byte("BearerCommand")) || bytes.Contains(contents, []byte("LastCommands")) || bytes.Contains(contents, []byte("GxDefaultPreemption")) || bytes.Contains(contents, []byte("GxRuleName")) || !bytes.Contains(contents, []byte(b.PolicyID)) {
		t.Fatal("incorrect history projection")
	}
	w, restored, err = OpenWAL(to, limit, identity, 43)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	live.LastCommands = nil
	live.SGWCommandSender = gtpv2.FTEID{}
	live.GxDefaultPreemption = DefaultPreemption{}
	if len(restored) != 1 || !reflect.DeepEqual(live, restored[0]) || w.Stats().Records != count || w.RecoveryCounter() != counter+1 {
		t.Fatalf("rollback count %d/%d counter %d/%d equal PDN=%v", w.Stats().Records, count, w.RecoveryCounter(), counter+1, reflect.DeepEqual(live, restored[0]))
	}
}
