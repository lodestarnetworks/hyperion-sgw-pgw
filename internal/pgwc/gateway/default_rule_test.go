package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type scriptedGate struct {
	*fakeUserPlane
	responses []error
	called    []bool
}

func (p *scriptedGate) SetDefaultGate(_ context.Context, _ *pfcpclient.Session, open bool, ul, dl uint64) error {
	p.called = append(p.called, open)
	if len(p.responses) == 0 {
		return nil
	}
	err := p.responses[0]
	p.responses = p.responses[1:]
	return err
}

func TestDefaultGateNeverAcknowledgesAmbiguousSxbResult(t *testing.T) {
	_, _, states := replayPGWC(t, 1)
	raw := states[0]
	raw.GxSessionID = "gx-fixture"
	raw.DefaultRule.Owner = "gx-fixture-default"
	store := session.NewStoreWithLimit(2)
	s, err := store.Create(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := &scriptedGate{fakeUserPlane: &fakeUserPlane{}, responses: []error{context.DeadlineExceeded}}
	g := &Gateway{store: store, up: p, config: Config{ProcedureTimeout: time.Second}}
	ctx := context.Background()
	if err = g.SetOwnedDefaultRule(ctx, s.ID, "foreign", false); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("foreign owner: %v", err)
	}
	if err = g.SetOwnedDefaultRule(ctx, s.ID, s.DefaultRule.Owner, false); !errors.Is(err, ErrDefaultGatePending) {
		t.Fatalf("timeout acknowledged: %v", err)
	}
	pending, _ := store.Find(s.ID)
	plan, err := userPlaneEstablishment(pending)
	if err != nil || !plan.DefaultGateClosed || !pending.DefaultRule.Pending {
		t.Fatal("crash replay would reopen an unresolved gate")
	}
	if err = g.SetOwnedDefaultRule(ctx, s.ID, s.DefaultRule.Owner, false); err != nil {
		t.Fatal(err)
	}
	closed, _ := store.Find(s.ID)
	if !closed.DefaultRule.Closed || closed.DefaultRule.Pending || len(p.called) != 2 {
		t.Fatal("retry did not confirm actual gate")
	}
	p.responses = []error{&pfcpclient.RejectedError{Cause: pfcp.CauseRuleCreationFailure}, nil}
	if err = g.SetOwnedDefaultRule(ctx, s.ID, s.DefaultRule.Owner, true); !errors.Is(err, pfcpclient.ErrRejected) {
		t.Fatalf("explicit rejection: %v", err)
	}
	closed, _ = store.Find(s.ID)
	if !closed.DefaultRule.Closed || closed.DefaultRule.Pending || len(p.called) != 4 || !p.called[2] || p.called[3] {
		t.Fatal("failed reopen neither confirmed nor retained prior closed gate")
	}
}
