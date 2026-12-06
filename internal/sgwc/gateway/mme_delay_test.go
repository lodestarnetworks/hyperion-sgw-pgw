package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type recordedBARs struct {
	calls  []time.Duration
	refuse bool
}

func (r *recordedBARs) SetNotificationDelay(_ context.Context, _ pfcpclient.Session, d time.Duration) error {
	r.calls = append(r.calls, d)
	if r.refuse && d > 0 {
		return &pfcpclient.RejectedError{Cause: pfcp.CauseRuleCreationFailure, Details: pfcp.RejectionDetails{OffendingIE: pfcp.IEDownlinkDataNotifyDelay}}
	}
	return nil
}

func TestMMEDelayGrantScopeFreshnessAndRetention(t *testing.T) {
	peer := netip.MustParseAddr("127.86.0.9")
	other := netip.MustParseAddr("127.86.0.10")
	up := new(recordedBARs)
	p := newMMEDelayPolicy(up)
	g := Gateway{mmeDelay: p, config: Config{ProcedureTimeout: time.Second}}
	a := session.Session{ID: 1, MMEControl: session.FTEID{IP: peer}}
	b := session.Session{ID: 2, MMEControl: session.FTEID{IP: peer}}
	c := session.Session{ID: 3, MMEControl: session.FTEID{IP: other}}
	apply := func(s session.Session) bool { return g.applyMMEDelay(context.Background(), s) }
	grant := func(peer netip.Addr, units byte, at time.Time) {
		p.learn(peer, gtpv2.Message{IEs: []gtpv2.IE{{Type: gtpv2.IEDelayValue, Value: []byte{units}}}}, at)
	}
	now := time.Now()
	grant(peer, 5, now)
	if !apply(a) || !apply(b) || apply(c) || apply(a) || len(up.calls) != 2 || up.calls[0] != 250*time.Millisecond {
		t.Fatalf("cross-session grant %+v", up.calls)
	}
	grant(peer, 0, now.Add(time.Millisecond))
	grant(peer, 255, now.Add(-time.Millisecond)) // Original older in-flight DDN answer.
	if apply(a) || apply(b) || len(up.calls) != 4 || up.calls[2] != 0 || up.calls[3] != 0 {
		t.Fatalf("zero and late ACK %+v", up.calls)
	}
	grant(peer, 255, now.Add(2*time.Millisecond))
	up.refuse = true
	if apply(b) || apply(b) || len(up.calls) != 6 || up.calls[4] != 12750*time.Millisecond || up.calls[5] != 0 {
		t.Fatalf("retention refusal: %+v", up.calls)
	}
	// The packet can immediately page when its worker rejects the requested hold.
	up.refuse = false
	p.set(other, time.Second, now.Add(-31*time.Second))
	if apply(c) {
		t.Fatal("stale recent-window grant applied")
	}
	p.set(other, time.Second, now)
	if !apply(c) {
		t.Fatal("fresh grant was ignored")
	}
	c.MMEControl.IP = netip.MustParseAddr("127.86.0.11")
	if apply(c) || up.calls[len(up.calls)-1] != 0 {
		t.Fatal("old owner delay survived MME relocation")
	}
	p.unknown(b.ID)
	if !apply(b) {
		t.Fatal("replay failed to rearm a retained episode")
	}
}
