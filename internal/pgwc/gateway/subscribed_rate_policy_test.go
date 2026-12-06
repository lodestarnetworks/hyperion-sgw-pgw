package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type rateGrantProbe struct {
	authorizedPolicy
	reserved, decisions, completions int
}

func (p *rateGrantProbe) ReserveSubscribedAPNRate(_ string, persist func() error) (bool, error) {
	p.reserved++
	return true, persist()
}
func (p *rateGrantProbe) AuthorizeSubscribedAPNRate(context.Context, string, string, APNRate, APNRate) (APNRate, error) {
	p.decisions++
	return APNRate{}, ErrSubscribedRateDenied
}
func (p *rateGrantProbe) CompleteSubscribedAPNRate(context.Context, string, string, APNRate, bool) error {
	p.completions++
	return nil
}

type rateProbePlane struct{ fakeUserPlane }

func (*rateProbePlane) SetAPNRate(context.Context, *pfcpclient.Session, uint64, uint64) error {
	return nil
}

func TestSubscribedGrantRetainsInitialPolicyWithoutLossReporting(t *testing.T) {
	peer := netip.MustParseAddrPort("127.0.0.1:2123")
	pool, _ := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 10)
	st := session.NewStore()
	policy := new(rateGrantProbe)
	g, err := New(Config{HSSSubscribedAPNAMBR: true, S5Listen: netip.AddrPortFrom(peer.Addr(), 0), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"), AllowedSGW: []netip.Addr{peer.Addr()}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(), PolicyPeer: policy}, st, pool, &rateProbePlane{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ctx := context.Background()
	resp, err := g.handleS5(ctx, peer, makeCreateRequest(t, peer.Addr()))
	if err != nil || resp == nil || responseCause(t, *resp) != 16 || st.Count() != 1 {
		t.Fatal("initial grant not established", err)
	}
	row := st.Snapshot()[0]
	if row.QCI != 7 || row.ARP != 4 || row.GxDefaultPreemption != (session.DefaultPreemption{Recorded: true, Capable: true}) {
		t.Fatal("could not verify the exact initial Gx grant on a subscribed-rate PDN")
	}
	cmd := commandFor(row, row.EBI)
	cmd.Header.MessageType = 64
	rate, _ := gtpv2.NewAMBRIE(0, 800000, 900000)
	cmd.IEs = append(cmd.IEs, rate)
	ack, err := g.handleS5(ctx, peer, cmd)
	if err != nil || ack == nil || responseCause(t, *ack) != 89 || policy.reserved != 1 || policy.decisions != 1 || policy.completions != 1 {
		t.Fatal("fresh binding did not reach the subscribed policy authorizer", err)
	}
	row, _ = st.Find(row.ID)
	legacy, err := st.Update(row.ID, row.Revision, func(s *session.Session) error { s.GxDefaultPreemption = session.DefaultPreemption{}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	cmd.Header.SequenceNumber++
	ack, err = g.handleS5(ctx, peer, cmd)
	after, _ := st.Find(row.ID)
	if err != nil || ack == nil || responseCause(t, *ack) != 68 || after.Revision != legacy.Revision || after.RateCommand != nil || policy.reserved != 1 || policy.decisions != 1 {
		t.Fatal("unproven old Gx binding admitted a subscribed change", err)
	}
}
