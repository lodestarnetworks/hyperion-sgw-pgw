package pfcpserver

import (
	assoc "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"testing"
	"time"
)

func TestReconciliationKeepsConflictedRuleForRetry(t *testing.T) {
	peer := netip.MustParseAddr("127.0.0.1")
	manager, err := assoc.New(assoc.Config{})
	if err != nil {
		t.Fatal(err)
	}
	store := rules.NewStore()
	current, err := store.Create(rules.Session{
		CPSEID: 10, UPSEID: 20,
		PDRs: map[uint16]rules.PDR{1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: peer}, FARID: 1}},
		FARs: map[uint32]rules.FAR{1: {ID: 1, ApplyAction: rules.ActionDrop, DestinationInterface: rules.DestinationCore}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := netip.AddrPortFrom(peer, 8805)
	s := &Server{config: Config{Advertise: peer, AllowedCP: []netip.Addr{peer}}, store: store, associations: manager,
		sessionOwner: map[uint64]netip.AddrPort{current.UPSEID: owner}, reconcilePending: make(map[netip.Addr]map[uint64]struct{})}
	manager.RestoreUnavailable(peer)
	manager.Setup(peer, peer, "", time.Now())
	s.beginReconciliation(peer)
	stale := s.pendingRevisions(peer)
	_, err = store.Update(current.UPSEID, current.Revision, func(rule *rules.Session) error {
		p := rule.PDRs[1]
		p.Precedence++
		rule.PDRs[1] = p
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count, complete := s.completeReconciliation(peer, stale); count != 0 || complete {
		t.Fatalf("conflicted purge %d, complete %t", count, complete)
	}
	if _, ok := s.reconcilePending[peer][current.UPSEID]; !ok || !s.owns(owner, current.UPSEID) {
		t.Fatal("pending ownership lost on purge conflict")
	}
	if s.AssociationState(peer) != assoc.StateReconciling {
		t.Fatal("left reconciliation on a failed delete")
	}
	s.WithReconciledUserPlane(func(uint64) { t.Fatal("error indications enabled during failed purge") })
	response := s.associationUpdate(peer)
	ie, _ := response.Find(pfcp.IECause)
	if cause, err := ie.Cause(); err != nil || cause != pfcp.CauseRequestAccepted {
		t.Fatalf("retry cause %v, %v", cause, err)
	}
	if _, ok := store.FindByUPSEID(current.UPSEID); ok || s.owns(owner, current.UPSEID) {
		t.Fatal("retry retained stale rule or owner")
	}
	enabled := false
	s.WithReconciledUserPlane(func(uint64) { enabled = true })
	if !enabled {
		t.Fatal("error indications stayed suppressed after successful purge")
	}
}
