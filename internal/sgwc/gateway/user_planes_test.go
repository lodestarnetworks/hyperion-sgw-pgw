package gateway

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// statusPlane is an SGW-U client for selection only: its PFCP methods are
// never called.
type statusPlane struct {
	UserPlane
	down bool
	load pfcpclient.LoadControl
}

func (p *statusPlane) Association() (pfcpclient.Association, bool) {
	return pfcpclient.Association{}, !p.down
}
func (p *statusPlane) LoadControl() pfcpclient.LoadControl { return p.load }

func testPlanes(t *testing.T, a, b *statusPlane, sa, sb UserPlaneSelection) *userPlanes {
	t.Helper()
	sa.Name, sb.Name = "a", "b"
	planes, err := newUserPlanes(
		UserPlaneConfig{UserPlaneSelection: sa, AccessIP: netip.MustParseAddr("10.1.0.1"), CoreIP: netip.MustParseAddr("10.2.0.1"), Plane: a},
		[]UserPlaneConfig{{UserPlaneSelection: sb, AccessIP: netip.MustParseAddr("10.1.0.2"), CoreIP: netip.MustParseAddr("10.2.0.2"), Plane: b}})
	if err != nil {
		t.Fatal(err)
	}
	return planes
}

func shares(t *testing.T, planes *userPlanes, n int, apn string, loc ueLocation) map[string]int {
	t.Helper()
	out := map[string]int{}
	for range n {
		p, err := planes.choose(apn, loc)
		if err != nil {
			t.Fatal(err)
		}
		out[p.Name]++
	}
	return out
}

// TS 23.214 clause 5.12.3: the CP function selects the UP function by APN, UE
// location, static capacity and dynamic load; TS 29.244 clauses 6.2.3-6.2.4.
func TestUserPlaneSelection(t *testing.T) {
	near := ueLocation{tac: 0x42, hasTAC: true}
	far := ueLocation{tac: 0x01, hasTAC: true}
	a, b := &statusPlane{}, &statusPlane{}
	t.Run("apn", func(t *testing.T) {
		planes := testPlanes(t, a, b, UserPlaneSelection{APNs: []string{"IMS"}}, UserPlaneSelection{})
		if got := shares(t, planes, 10, "internet", ueLocation{}); got["b"] != 10 {
			t.Fatalf("internet placed %v; only b serves it", got)
		}
		if got := shares(t, planes, 10, "ims", ueLocation{}); got["a"] != 5 || got["b"] != 5 {
			t.Fatalf("ims placed %v; both serve it equally", got)
		}
	})
	t.Run("location", func(t *testing.T) {
		planes := testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{TACs: []uint16{0x42}, ENBIDs: []uint32{0x12345}})
		if got := shares(t, planes, 6, "internet", near); got["b"] != 6 {
			t.Fatalf("UE in TAC 0x42 placed %v", got)
		}
		if got := shares(t, planes, 6, "internet", ueLocation{enb: 0x12345, hasENB: true}); got["b"] != 6 {
			t.Fatalf("UE under eNodeB 0x12345 placed %v", got)
		}
		if got := shares(t, planes, 6, "internet", far); got["a"] != 6 {
			t.Fatalf("UE elsewhere placed %v; a has no location restriction", got)
		}
		b.down = true
		if got := shares(t, planes, 6, "internet", near); got["a"] != 6 {
			t.Fatalf("near SGW-U unassociated, placed %v", got)
		}
		b.down = false
	})
	t.Run("capacity and load", func(t *testing.T) {
		planes := testPlanes(t, a, b, UserPlaneSelection{Capacity: 300}, UserPlaneSelection{})
		if got := shares(t, planes, 400, "internet", ueLocation{}); got["a"] != 300 || got["b"] != 100 {
			t.Fatalf("capacity 300:100 placed %v", got)
		}
		planes = testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{})
		b.load = pfcpclient.LoadControl{Known: true, Metric: 50}
		if got := shares(t, planes, 300, "internet", ueLocation{}); got["a"] != 200 || got["b"] != 100 {
			t.Fatalf("load 0 %% vs 50 %% placed %v", got)
		}
		b.load = pfcpclient.LoadControl{Known: true, Metric: 0, Reduction: 50}
		if got := shares(t, planes, 300, "internet", ueLocation{}); got["a"] != 200 || got["b"] != 100 {
			t.Fatalf("overload reduction 50 %% placed %v", got)
		}
		b.load = pfcpclient.LoadControl{Known: true, Reduction: 100}
		if got := shares(t, planes, 10, "internet", ueLocation{}); got["a"] != 10 {
			t.Fatalf("an SGW-U shedding all new signalling was chosen: %v", got)
		}
		a.load = pfcpclient.LoadControl{Known: true, Metric: 100}
		b.load = pfcpclient.LoadControl{Known: true, Metric: 100}
		if got := shares(t, planes, 4, "internet", ueLocation{}); got["a"]+got["b"] != 4 {
			t.Fatalf("full SGW-Us must still take PDNs: %v", got)
		}
		a.load, b.load = pfcpclient.LoadControl{}, pfcpclient.LoadControl{}
	})
	t.Run("drain", func(t *testing.T) {
		planes := testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{Drain: true, TACs: []uint16{0x42}})
		if got := shares(t, planes, 6, "internet", near); got["a"] != 6 {
			t.Fatalf("a draining SGW-U took new PDNs: %v", got)
		}
	})
	t.Run("none available", func(t *testing.T) {
		planes := testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{})
		a.down, b.down = true, true
		if _, err := planes.choose("internet", ueLocation{}); !errors.Is(err, ErrNoUserPlane) {
			t.Fatalf("choose with every SGW-U down: %v", err)
		}
		a.down, b.down = false, false
	})
	t.Run("single", func(t *testing.T) {
		single, err := newUserPlanes(UserPlaneConfig{AccessIP: netip.MustParseAddr("10.1.0.1"), CoreIP: netip.MustParseAddr("10.2.0.1"), Plane: &statusPlane{down: true}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := single.choose("anything", far); err != nil || p.Name != "primary" {
			t.Fatalf("one SGW-U must always be chosen, as before: %v %v", p, err)
		}
	})
}

func TestUELocationFromULI(t *testing.T) {
	tai := []byte{0x00, 0xf1, 0x10, 0x00, 0x42}
	ecgi := []byte{0x00, 0xf1, 0x10, 0x01, 0x23, 0x45, 0x07}
	for _, tc := range []struct {
		flags byte
		value []byte
		want  ueLocation
	}{
		{0x08, tai, ueLocation{tac: 0x42, hasTAC: true}},
		{0x10, ecgi, ueLocation{enb: 0x12345, hasENB: true}},
		{0x18, append(append([]byte{}, tai...), ecgi...), ueLocation{tac: 0x42, hasTAC: true, enb: 0x12345, hasENB: true}},
	} {
		m := gtpv2.Message{IEs: []gtpv2.IE{{Type: gtpv2.IEULI, Value: append([]byte{tc.flags}, tc.value...)}}}
		if got := locationOf(m); got != tc.want {
			t.Fatalf("flags %#x: %+v, want %+v", tc.flags, got, tc.want)
		}
	}
	if got := locationOf(gtpv2.Message{}); got != (ueLocation{}) {
		t.Fatalf("no ULI: %+v", got)
	}
}

// With several SGW-Us a recovered PDN must belong to exactly one configured
// SGW-U; with one SGW-U nothing is checked, as before.
func TestRecoveredPDNsMustBelongToAConfiguredUserPlane(t *testing.T) {
	a, b := &statusPlane{}, &statusPlane{}
	planes := testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{})
	bearer := func(access, core string) session.Bearer {
		return session.Bearer{EBI: 5, Default: true, SGWUAccess: session.FTEID{TEID: 1, IP: netip.MustParseAddr(access)}, SGWUCore: session.FTEID{TEID: 2, IP: netip.MustParseAddr(core)}}
	}
	onB := session.Session{ID: 1, Bearers: map[uint8]session.Bearer{5: bearer("10.1.0.2", "10.2.0.2")}}
	if err := planes.validate([]session.Session{onB}); err != nil {
		t.Fatal(err)
	}
	if planes.of(onB).Name != "b" {
		t.Fatal("PDN with b's addresses not owned by b")
	}
	gone := session.Session{ID: 2, Bearers: map[uint8]session.Bearer{5: bearer("10.1.0.9", "10.2.0.9")}}
	if err := planes.validate([]session.Session{gone}); err == nil {
		t.Fatal("PDN on an unconfigured SGW-U accepted")
	}
	split := session.Session{ID: 3, Bearers: map[uint8]session.Bearer{5: bearer("10.1.0.1", "10.2.0.2")}}
	if err := planes.validate([]session.Session{split}); err == nil {
		t.Fatal("PDN spanning two SGW-Us accepted")
	}
	single, _ := newUserPlanes(UserPlaneConfig{AccessIP: netip.MustParseAddr("10.1.0.1"), CoreIP: netip.MustParseAddr("10.2.0.1"), Plane: a}, nil)
	if err := single.validate([]session.Session{gone}); err != nil || single.of(gone).Name != "primary" {
		t.Fatal("one SGW-U must keep accepting every recovered PDN")
	}
}
