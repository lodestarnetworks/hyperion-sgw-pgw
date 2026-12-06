package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestConditionalDedicatedQoSRequiresOriginalGeneration(t *testing.T) {
	f := newSwitchCase(t)
	const id = "pgw.test;00000000000000000000000000000001"
	const policy = "same-policy"
	profile := f.g.profiles[f.source.APN]
	enabled := true
	profile.GxDedicatedRules = &enabled
	f.g.profiles[f.source.APN] = profile
	update := func(fn func(*session.Session)) session.Session {
		t.Helper()
		now := f.row()
		result, err := f.g.store.Update(now.ID, now.Revision, func(s *session.Session) error { fn(s); return nil })
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	initial := update(func(s *session.Session) {
		s.GxSessionID = id
		b := s.DedicatedBearers[6]
		b.PolicyID = policy
		s.DedicatedBearers[6] = b
	})
	b := initial.DedicatedBearers[6]
	owner := DedicatedQoSOwner{Session: initial.ID, Revision: initial.Revision, EBI: b.EBI, Tunnel: b.PGWUser}
	desired := bearerQoS(b)
	call := func(gx, rule string, want error) {
		t.Helper()
		before := f.row().Revision
		_, err := f.g.AmendOwnedDedicatedQoS(context.Background(), gx, rule, owner, desired)
		if !errors.Is(err, want) || f.row().Revision != before {
			t.Fatalf("conditional call err %v, before/after revision %d/%d", err, before, f.row().Revision)
		}
	}
	call(id, policy, nil) // identical non-mutating operation on captured revision
	call("other", policy, ErrBearerNotFound)
	call(id, "different", ErrBearerNotFound)
	desired.UplinkMBR += 1000
	update(func(s *session.Session) {
		b := s.DedicatedBearers[6]
		b.UplinkMBR = desired.UplinkMBR
		s.DedicatedBearers[6] = b
	})
	call(id, policy, nil) // PGW committed before Gx could persist its outcome
	desired.UplinkMBR += 1000
	call(id, policy, ErrBearerNotFound) // later revision still needs a change
	desired.UplinkMBR -= 1000
	replacement := f.row().DedicatedBearers[6]
	update(func(s *session.Session) { delete(s.DedicatedBearers, 6) })
	call(id, policy, ErrBearerNotFound)
	update(func(s *session.Session) { s.DedicatedBearers[6] = replacement })
	// Same owner, name, EBI, tunnel, rule IDs, TFT and desired QoS. Revision
	// is the remaining discriminator and an identical replacement must fail.
	call(id, policy, ErrBearerNotFound)
}
