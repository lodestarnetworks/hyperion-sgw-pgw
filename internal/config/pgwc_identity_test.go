package config

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// Every Gx setting other than the peer identity and addresses changes only
// how the PGW-C talks to its PCRF, never who owns the PGW session journal. A
// setting that entered the state identity would make the next start refuse
// the journal (as the ipv4_link_mtu change did on 1 Dec 2026), so turning a
// Gx feature on would need a fresh PGW-C.
func TestGxSwitchesLeavePGWCStateIdentity(t *testing.T) {
	identity := map[string]bool{"OriginHost": true, "OriginRealm": true, "PeerHost": true, "PeerRealm": true, "BindIP": true, "PeerAddress": true}
	base := PGWC{Gx: &GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "10.0.0.1", PeerAddress: "10.0.0.2:3868"}}
	want, err := PGWCStateIdentity(base)
	if err != nil {
		t.Fatal(err)
	}
	fields := reflect.TypeOf(GxPeer{})
	for i := range fields.NumField() {
		field := fields.Field(i)
		if identity[field.Name] {
			continue
		}
		gx := *base.Gx
		value := reflect.ValueOf(&gx).Elem().Field(i)
		switch value.Kind() {
		case reflect.Bool:
			value.SetBool(true)
		case reflect.String:
			value.SetString("10.9.9.9")
		case reflect.Int:
			value.SetInt(7)
		case reflect.Map:
			value.Set(reflect.MakeMap(value.Type()))
			value.SetMapIndex(reflect.ValueOf("internet"), reflect.Zero(value.Type().Elem()))
		default:
			t.Fatalf("gx field %s: kind %s not covered", field.Name, value.Kind())
		}
		changed := base
		changed.Gx = &gx
		got, err := PGWCStateIdentity(changed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("gx setting %s changes the PGW-C state identity", field.Name)
		}
	}
}

// B5: an unset gx_dedicated_rules keeps the pre-flag behaviour (rules on the
// APN named "ims" only) and says so, so the operator can set it explicitly.
func TestLegacyGxDedicatedRulesDefault(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		profile         PGWCAPNProfile
		enabled, legacy bool
	}{
		{PGWCAPNProfile{APN: "ims"}, true, true},
		{PGWCAPNProfile{APN: "internet"}, false, true},
		{PGWCAPNProfile{APN: "ims", GxDedicatedRules: &off}, false, false},
		{PGWCAPNProfile{APN: "dispatch", GxDedicatedRules: &on}, true, false},
	} {
		enabled, legacy := tc.profile.GxDedicatedRulesEnabled()
		if enabled != tc.enabled || legacy != tc.legacy {
			t.Errorf("%s flag=%v: enabled=%v legacy=%v", tc.profile.APN, tc.profile.GxDedicatedRules, enabled, legacy)
		}
	}
	notices := LegacyGxDedicatedRuleNotices([]PGWCAPNProfile{{APN: "ims"}, {APN: "internet", GxDedicatedRules: &off}})
	if len(notices) != 1 || !strings.Contains(notices[0], `"ims"`) {
		t.Fatalf("notices %q", notices)
	}
}
