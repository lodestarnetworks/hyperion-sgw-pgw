package gx

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func restartRig(t *testing.T, mode string, originState bool, osi uint32, watchdogState ...bool) *pgwRig {
	r := newPGWRig(t, rigOptions{
		pcrf: gxtest.Config{OriginState: osi, WatchdogWithoutOriginState: len(watchdogState) == 1 && !watchdogState[0]},
		gx: func(c *config.GxPeer) {
			c.AsyncRuleReports, c.ReportLocation = true, true
			c.PCRFRestart, c.PCRFRestartOriginState = mode, originState
		},
		gateway: func(g *gateway.Config) { g.ChangeNotification = true },
	})
	// The PCRF subscribes to location changes, so the PGW sends CCR-Us.
	r.pcrf.SetResponder(func(p *gxtest.PCRF, req gxtest.Request) *diam.Message {
		a := gxtest.DefaultResponder(p, req)
		if req.Type == gxtest.CreditInitial {
			a.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, gxtest.Vendor, datatype.Enumerated(userLocationChange))
		}
		return a
	})
	return r
}

func countCredit(p *gxtest.PCRF, typ uint32) int {
	n := 0
	for _, r := range p.Requests() {
		if r.Type == typ {
			n++
		}
	}
	return n
}

func deleteBearers(r *pgwRig, cause uint8) int {
	n := 0
	for _, m := range r.bearerRequests() {
		if m.Header.MessageType != gtpv2.MessageDeleteBearerRequest {
			continue
		}
		if ie, ok := m.Find(gtpv2.IECause, 0); ok {
			if c, err := ie.Cause(); err == nil && c.Value == cause {
				n++
			}
		}
	}
	return n
}

// TS 29.212 clause 4.5.21: after the PCRF answers that it no longer holds a
// Gx session, the PCEF sends it no further CCR-U and, with keep, leaves the
// PDN connection up on its installed policy.
func TestPCRFLostSessionIsKept(t *testing.T) {
	r := restartRig(t, pcrfRestartKeep, false, 0)
	if cause, _ := r.attach("001010000000301"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	pdn := r.store.Snapshot()[0]
	if err := r.pcrf.Restart(0); err != nil {
		t.Fatal(err)
	}
	r.wait(func() bool { return !r.peer.Ready() })
	r.wait(r.peer.Ready)
	r.changeNotification(pdn, 0x1234)
	r.wait(func() bool { return r.peer.RestartCounters().LostSessions == 1 })
	if countCredit(r.pcrf, gxtest.CreditUpdate) != 1 {
		t.Fatal("the lost session must have sent exactly the one CCR-U the PCRF refused")
	}
	r.changeNotification(pdn, 0x1235)
	r.wait(func() bool { return r.peer.RestartCounters().Suppressed == 1 })
	time.Sleep(200 * time.Millisecond)
	if countCredit(r.pcrf, gxtest.CreditUpdate) != 1 {
		t.Fatal("a CCR-U reached a PCRF known to have lost the session")
	}
	if _, ok := r.session(pdn.GxSessionID); !ok || deleteBearers(r, gtpv2.CauseReactivationRequested) != 0 {
		t.Fatal("keep must leave the PDN connection up")
	}
	r.peer.mu.Lock()
	_, busy := r.peer.jobs[pdn.GxSessionID]
	r.peer.mu.Unlock()
	if busy {
		t.Fatal("the lost session's location report never completed")
	}
}

// TS 23.007 clause 17.1A.2: with release, the PDN connection of a lost Gx
// session is released with Delete Bearer "Reactivation requested", and the
// PGW then ends the Gx session and frees the PDN.
func TestPCRFLostSessionIsReleasedForReactivation(t *testing.T) {
	r := restartRig(t, pcrfRestartRelease, false, 0)
	if cause, _ := r.attach("001010000000302"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	pdn := r.store.Snapshot()[0]
	if err := r.pcrf.Restart(0); err != nil {
		t.Fatal(err)
	}
	r.wait(func() bool { return !r.peer.Ready() })
	r.wait(r.peer.Ready)
	r.changeNotification(pdn, 0x2234)
	r.wait(func() bool { return deleteBearers(r, gtpv2.CauseReactivationRequested) == 1 })
	r.wait(func() bool { _, ok := r.session(pdn.GxSessionID); return !ok })
	r.wait(func() bool { c := r.peer.RestartCounters(); return c.Releases == 1 && c.LostSessions == 0 })
	if total, _ := r.peer.BindingCounts(); total != 0 {
		t.Fatalf("Gx binding kept after release: %d", total)
	}
}

// RFC 6733 clause 8.16 with gx.pcrf_restart_origin_state: a higher
// Origin-State-Id marks every older Gx session lost at once, before any CCR-U.
// Sessions authorised after the restart are not touched.
func TestPCRFOriginStateRestartReleasesOlderSessions(t *testing.T) {
	r := restartRig(t, pcrfRestartRelease, true, 100)
	for _, imsi := range []string{"001010000000311", "001010000000312"} {
		if cause, _ := r.attach(imsi); cause != gtpv2.CauseRequestAccepted {
			t.Fatalf("attach cause %d", cause)
		}
	}
	for _, s := range r.store.Snapshot() {
		r.peer.mu.Lock()
		stamp := r.peer.bindings[s.GxSessionID].OriginState
		r.peer.mu.Unlock()
		if stamp != 100 {
			t.Fatalf("Gx session stamped with Origin-State-Id %d, want 100", stamp)
		}
	}
	if err := r.pcrf.Restart(200); err != nil {
		t.Fatal(err)
	}
	r.wait(func() bool { return deleteBearers(r, gtpv2.CauseReactivationRequested) == 2 })
	r.wait(func() bool { return len(r.store.Snapshot()) == 0 })
	if c := r.peer.RestartCounters(); c.Restarts != 1 || c.LostTotal != 2 {
		t.Fatalf("restart counters %+v", c)
	}
	if countCredit(r.pcrf, gxtest.CreditUpdate) != 0 {
		t.Fatal("CCR-U sent for a session the PCRF lost")
	}
	r.wait(r.peer.Ready)
	if cause, _ := r.attach("001010000000313"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach after restart: cause %d", cause)
	}
	time.Sleep(time.Second)
	if len(r.store.Snapshot()) != 1 || deleteBearers(r, gtpv2.CauseReactivationRequested) != 2 {
		t.Fatal("a session authorised after the restart was released")
	}
}

// A lower Origin-State-Id is not a restart: the other host of a PCRF pair
// took over with the same sessions.
func TestPCRFOriginStateFailoverKeepsSessions(t *testing.T) {
	r := restartRig(t, pcrfRestartRelease, true, 200)
	if cause, _ := r.attach("001010000000321"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	if err := r.pcrf.Failover(150); err != nil {
		t.Fatal(err)
	}
	r.wait(func() bool { return !r.peer.Ready() })
	r.wait(r.peer.Ready)
	time.Sleep(time.Second)
	if c := r.peer.RestartCounters(); c.LostTotal != 0 || len(r.store.Snapshot()) != 1 {
		t.Fatalf("failover treated as restart: %+v", c)
	}
}

// A PCRF whose watchdog answers carry no Origin-State-Id (any go-diameter
// v4.3.0 server) reveals its restart in the next answer that does, here the
// CCA-I of a new attach. That new session is authorised by the restarted
// PCRF and stays; the older one is released.
func TestPCRFOriginStateRestartSeenInInitialAnswer(t *testing.T) {
	r := restartRig(t, pcrfRestartRelease, true, 100, false)
	if cause, _ := r.attach("001010000000331"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	old := r.store.Snapshot()[0]
	r.peer.mu.Lock()
	stamp := r.peer.bindings[old.GxSessionID].OriginState
	r.peer.mu.Unlock()
	if stamp != 100 {
		t.Fatalf("session stamped %d from the CCA-I, want 100", stamp)
	}
	if err := r.pcrf.Restart(200); err != nil {
		t.Fatal(err)
	}
	r.wait(func() bool { return !r.peer.Ready() })
	r.wait(r.peer.Ready)
	if c := r.peer.RestartCounters(); c.LostTotal != 0 {
		t.Fatalf("restart detected without an Origin-State-Id: %+v", c)
	}
	if cause, _ := r.attach("001010000000332"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach after restart: cause %d", cause)
	}
	r.wait(func() bool { _, ok := r.session(old.GxSessionID); return !ok })
	if c := r.peer.RestartCounters(); c.Restarts != 1 || c.LostTotal != 1 || len(r.store.Snapshot()) != 1 {
		t.Fatalf("after restart: %+v, %d PDNs", c, len(r.store.Snapshot()))
	}
	fresh := r.store.Snapshot()[0]
	r.peer.mu.Lock()
	stamp = r.peer.bindings[fresh.GxSessionID].OriginState
	r.peer.mu.Unlock()
	if stamp != 200 {
		t.Fatalf("new session stamped %d, want 200", stamp)
	}
}

// The Origin-State-Id stamp survives a PGW-C restart, so a PCRF restart
// during PGW-C downtime is still found, and readers that predate the field
// (the rollback target) ignore it.
func TestOriginStateStampIsReplayedAndIgnorable(t *testing.T) {
	path := t.TempDir() + "/gx"
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.1:3868", AsyncRuleReports: true, PCRFRestart: pcrfRestartKeep, PCRFRestartOriginState: true}
	p, err := Open(cfg, path, 1<<20, 8, []byte("stamp"), nil)
	if err != nil {
		t.Fatal(err)
	}
	id := cfg.OriginHost + ";0123456789abcdef0123456789abcdef"
	p.mu.Lock()
	err = p.write(binding{ID: id, APN: "ims", OriginState: 4711})
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p, err = Open(cfg, path, 1<<20, 8, []byte("stamp"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := p.bindings[id].OriginState; got != 4711 {
		t.Fatalf("stamp after replay %d", got)
	}
	raw, err := p.bindings[id].encode()
	if err != nil {
		t.Fatal(err)
	}
	var older struct {
		ID, APN string
		Number  uint32 `json:",omitempty"`
	}
	if err := json.Unmarshal(raw, &older); err != nil || older.ID != id || older.APN != "ims" {
		t.Fatalf("pre-stamp reader: %v %+v", err, older)
	}
	unstamped, _ := binding{ID: id, APN: "ims"}.encode()
	if bytes.Contains(unstamped, []byte("OriginState")) {
		t.Fatal("an unstamped binding changed its journal record")
	}
}
