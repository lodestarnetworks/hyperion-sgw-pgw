package gy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/diameter"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const testIMSI = "001010123456789"

type fakeControl struct {
	mu       sync.Mutex
	client   *Client
	applied  chan []Quota
	queried  chan []uint32
	released chan uint64
	// usage answers a query with an immediate report of this many octets.
	usage uint64
	// releaseNow ends the PDN at once, as the gateway would.
	releaseNow bool
}

func newControl() *fakeControl {
	return &fakeControl{applied: make(chan []Quota, 16), queried: make(chan []uint32, 16), released: make(chan uint64, 16)}
}

func (f *fakeControl) ApplyQuota(_ context.Context, _ uint64, quotas []Quota) error {
	f.applied <- quotas
	return nil
}

func (f *fakeControl) QueryUsage(_ context.Context, cpSEID uint64, urrIDs []uint32) error {
	f.queried <- urrIDs
	f.mu.Lock()
	usage, client := f.usage, f.client
	f.mu.Unlock()
	reports := make([]usagereport.Report, 0, len(urrIDs))
	for _, id := range urrIDs {
		reports = append(reports, report(id, pfcp.UsageReportTriggerImmediate, usage/2, usage-usage/2))
	}
	go client.Usage(cpSEID, reports)
	return nil
}

func (f *fakeControl) ReleasePDN(_ context.Context, cpSEID uint64) error {
	f.released <- cpSEID
	f.mu.Lock()
	now, client := f.releaseNow, f.client
	f.mu.Unlock()
	if now {
		go client.Released(cpSEID)
	}
	return nil
}

var reportClock = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func report(urr uint32, trigger uint32, up, down uint64) usagereport.Report {
	start := reportClock
	reportClock = reportClock.Add(10 * time.Second)
	return usagereport.Report{CPSEID: 1, URRID: urr, Trigger: trigger, UplinkBytes: up, DownlinkBytes: down,
		StartTime: start, EndTime: start.Add(10 * time.Second)}
}

func testClient(t *testing.T, dir string, control *fakeControl, handling FailureHandling, live []LivePDN, peers ...*fakeOCS) *Client {
	t.Helper()
	cfg := Config{OriginHost: "pgw.test", OriginRealm: "pgw.realm",
		RatingGroups: map[string][]RatingGroupConfig{"internet": {{RatingGroup: 100, ServiceIdentifier: 1}}},
		Tx:           300 * time.Millisecond, FailureHandling: handling, QueryTimeout: time.Second,
		TerminationRetry: 100 * time.Millisecond, TickInterval: 50 * time.Millisecond,
		JournalPath: filepath.Join(dir, "pgw-c.gy"), JournalIdentity: []byte("pgw-c-gy-test"), JournalMaxBytes: 1 << 20}
	for _, peer := range peers {
		cfg.Peers = append(cfg.Peers, peer.peer())
	}
	client, err := Open(cfg, control, live)
	if err != nil {
		t.Fatal(err)
	}
	control.mu.Lock()
	control.client = client
	control.mu.Unlock()
	return client
}

func run(t *testing.T, client *Client) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { client.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for client.Stats().PeersReady == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return func() { cancel(); <-done; client.Close() }
}

func initiate(client *Client, subscriber Subscriber) (InitiateResult, error) {
	return client.Initiate(context.Background(), InitiateRequest{CPSEID: 1, Subscriber: subscriber, Access: Access{
		ChargingID: 0x01020304, APN: "internet", EBI: 5, PDNType: 1, IPv4: netip.MustParseAddr("10.45.0.2"),
		SGWAddress: netip.MustParseAddr("10.0.0.1"), PGWAddress: netip.MustParseAddr("10.0.0.2"), RAT: 6,
	}})
}

func grant(total, threshold uint64) Grant {
	return Grant{RatingGroup: 100, Units: Units{HasTotal: true, Total: total}, VolumeThreshold: threshold}
}

func awaitQuota(t *testing.T, control *fakeControl) []Quota {
	t.Helper()
	select {
	case quotas := <-control.applied:
		return quotas
	case <-time.After(5 * time.Second):
		t.Fatal("no quota applied")
		return nil
	}
}

// TS 32.299 clause 6.4 and RFC 4006 sections 5.1-5.3: CCR-I reserves units
// per rating group, a threshold report asks for more with Used-Service-Unit,
// CCR-T reports the final usage, and CC-Request-Number counts the requests.
func TestCreditSessionLifecycle(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(request ccr) reply {
		switch request.Kind {
		case requestInitial:
			return reply{Grants: []Grant{grant(10_000_000, 2_000_000)}}
		case requestUpdate:
			return reply{Grants: []Grant{grant(20_000_000, 2_000_000)}}
		}
		return reply{}
	})
	control := newControl()
	client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	defer stop()

	result, err := initiate(client, Subscriber{IMSI: testIMSI, Pseudonym: "key-1"})
	if err != nil {
		t.Fatal(err)
	}
	initial := ocs.next(t)
	if initial.Kind != requestInitial || initial.Number != 0 || initial.Subscriptions[subscriptionIMSI] != testIMSI ||
		initial.Subscriptions[subscriptionPrivate] != "" || initial.APN != "internet" ||
		!bytes.Equal(initial.ChargingID, binary.BigEndian.AppendUint32(nil, 0x01020304)) || !initial.Groups[100].Requested {
		t.Fatalf("CCR-I = %+v", initial)
	}
	if !result.Charged || len(result.Quotas) != 1 {
		t.Fatalf("result %+v", result)
	}
	quota := result.Quotas[0]
	if quota.URRID != QuotaURRBase || !quota.HasVolume || quota.VolumeTotal != 10_000_000 || quota.VolumeThreshold != 8_000_000 {
		t.Fatalf("quota %+v", quota)
	}
	if err := client.Commit(1); err != nil {
		t.Fatal(err)
	}

	interval := report(QuotaURRBase, pfcp.UsageReportTriggerVolumeThreshold, 3_000_000, 5_000_000)
	interval.HasMeasuredDuration, interval.MeasuredDuration = true, 4*time.Second
	client.Usage(1, []usagereport.Report{interval})
	update := ocs.next(t)
	used := update.Groups[100].Used
	if update.Kind != requestUpdate || update.Number != 1 || update.Retransmitted || used == nil || used.Input != 3_000_000 || used.Output != 5_000_000 ||
		used.Seconds != 4 || update.Groups[100].Reason != int64(ReasonThreshold) || !update.Groups[100].Requested {
		t.Fatalf("CCR-U = %+v used %+v", update, used)
	}
	if quotas := awaitQuota(t, control); quotas[0].VolumeTotal != 20_000_000 || quotas[0].VolumeThreshold != 18_000_000 {
		t.Fatalf("updated quota %+v", quotas)
	}

	// The final usage arrives from the Session Deletion Response, then the
	// PDN is released.
	client.Usage(1, []usagereport.Report{report(QuotaURRBase, pfcp.UsageReportTriggerTermination, 100, 200)})
	client.Released(1)
	final := ocs.next(t)
	if final.Kind != requestTermination || final.Number != 2 || final.Termination != terminationLogout ||
		final.Groups[100].Used == nil || final.Groups[100].Used.Input != 100 || final.Groups[100].Used.Output != 200 ||
		final.Groups[100].Reason != int64(ReasonFinal) || final.Groups[100].Requested {
		t.Fatalf("CCR-T = %+v", final)
	}
	deadline := time.Now().Add(3 * time.Second)
	for client.Stats().Sessions != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stats := client.Stats(); stats.Sessions != 0 || stats.Answers[requestTermination] != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

// Without an identity switch, the OCS gets only the salted subscriber key
// (END_USER_PRIVATE), never an IMSI, MSISDN or IMEISV.
func TestPseudonymousSubscription(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(ccr) reply { return reply{Grants: []Grant{grant(1_000, 0)}} })
	control := newControl()
	client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	defer stop()
	if _, err := initiate(client, Subscriber{Pseudonym: "salted-key"}); err != nil {
		t.Fatal(err)
	}
	initial := ocs.next(t)
	if len(initial.Subscriptions) != 1 || initial.Subscriptions[subscriptionPrivate] != "salted-key" || initial.IMEISV != "" {
		t.Fatalf("subscriptions %+v imeisv %q", initial.Subscriptions, initial.IMEISV)
	}
}

// RFC 4006 section 8.33: when the grant's Validity-Time ends, the client
// reports the usage and asks again with reason VALIDITY_TIME.
func TestValidityTimeReauthorises(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(request ccr) reply {
		g := grant(1_000_000, 0)
		if request.Kind == requestInitial {
			g.ValidityTime = time.Second
		}
		return reply{Grants: []Grant{g}}
	})
	control := newControl()
	control.usage = 4000
	client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	defer stop()
	if _, err := initiate(client, Subscriber{Pseudonym: "k"}); err != nil {
		t.Fatal(err)
	}
	ocs.next(t)
	client.Commit(1)
	select {
	case urrs := <-control.queried:
		if len(urrs) != 1 || urrs[0] != QuotaURRBase {
			t.Fatalf("queried %v", urrs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("validity expiry did not query the usage")
	}
	update := ocs.next(t)
	if update.Kind != requestUpdate || update.Groups[100].Reason != int64(ReasonValidityTime) || update.Groups[100].Used.Input+update.Groups[100].Used.Output != 4000 {
		t.Fatalf("CCR-U %+v", update)
	}
}

// RFC 4006 section 5.6.1: with Final-Unit-Action TERMINATE the PDN ends
// once the final units are used, then CCR-T reports them.
func TestFinalUnitTerminatesThePDN(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(request ccr) reply {
		g := grant(500_000, 100_000)
		g.Final = &FinalUnit{Action: FinalTerminate}
		return reply{Grants: []Grant{g}}
	})
	control := newControl()
	control.releaseNow = true
	client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	defer stop()
	result, err := initiate(client, Subscriber{Pseudonym: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Quotas[0].VolumeThreshold != 0 {
		t.Fatalf("final units carry a threshold: %+v", result.Quotas[0])
	}
	ocs.next(t)
	client.Commit(1)
	client.Usage(1, []usagereport.Report{report(QuotaURRBase, pfcp.UsageReportTriggerVolumeQuota, 200_000, 300_000)})
	select {
	case <-control.released:
	case <-time.After(5 * time.Second):
		t.Fatal("final units did not release the PDN")
	}
	final := ocs.next(t)
	if final.Kind != requestTermination || final.Groups[100].Used.Input+final.Groups[100].Used.Output != 500_000 {
		t.Fatalf("CCR-T %+v", final)
	}
}

// RFC 4006 section 5.5: RAR is answered with LIMITED_SUCCESS and followed by
// a CCR-U with FORCED_REAUTHORISATION. RFC 6733 section 8.5: ASR releases
// the PDN.
func TestOCSReAuthAndAbort(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(ccr) reply { return reply{Grants: []Grant{grant(1_000_000, 0)}} })
	control := newControl()
	control.usage = 10
	client := testClient(t, t.TempDir(), control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	defer stop()
	if _, err := initiate(client, Subscriber{Pseudonym: "k"}); err != nil {
		t.Fatal(err)
	}
	initial := ocs.next(t)
	client.Commit(1)
	ocs.request(diam.ReAuth, initial.SessionID)
	if code := <-ocs.raa; code != resultLimitedSuccess {
		t.Fatalf("RAA %d", code)
	}
	update := ocs.next(t)
	if update.Kind != requestUpdate || update.Groups[100].Reason != int64(ReasonForcedReauthorise) {
		t.Fatalf("CCR-U after RAR %+v", update)
	}
	awaitQuota(t, control)
	ocs.request(diam.ReAuth, "pgw.test;unknown")
	if code := <-ocs.raa; code != resultUnknownSession {
		t.Fatalf("RAA for an unknown session %d", code)
	}
	ocs.request(diam.AbortSession, initial.SessionID)
	if code := <-ocs.asa; code != resultSuccess {
		t.Fatalf("ASA %d", code)
	}
	select {
	case <-control.released:
	case <-time.After(5 * time.Second):
		t.Fatal("ASR did not release the PDN")
	}
	client.Released(1)
	if final := ocs.next(t); final.Kind != requestTermination || final.Termination != terminationAdmin {
		t.Fatalf("CCR-T after ASR %+v", final)
	}
}

// RFC 4006 section 5.7: when the OCS does not answer within Tx, TERMINATE
// refuses the PDN, CONTINUE lets it run without quotas, and
// RETRY_AND_TERMINATE fails over to the next OCS with the T flag.
func TestTxAndFailureHandling(t *testing.T) {
	silent := func(ccr) reply { return reply{Silent: true} }
	t.Run("terminate", func(t *testing.T) {
		ocs := startOCS(t, "ocs.test", silent)
		client := testClient(t, t.TempDir(), newControl(), FailureTerminate, nil, ocs)
		stop := run(t, client)
		defer stop()
		if _, err := initiate(client, Subscriber{Pseudonym: "k"}); err == nil {
			t.Fatal("a silent OCS admitted the PDN")
		}
		if client.Stats().Sessions != 0 {
			t.Fatal("kept a refused session")
		}
	})
	t.Run("continue", func(t *testing.T) {
		ocs := startOCS(t, "ocs.test", silent)
		client := testClient(t, t.TempDir(), newControl(), FailureContinue, nil, ocs)
		stop := run(t, client)
		defer stop()
		result, err := initiate(client, Subscriber{Pseudonym: "k"})
		if err != nil || !result.Uncontrolled || len(result.Quotas) != 0 {
			t.Fatalf("continue %+v %v", result, err)
		}
		if stats := client.Stats(); stats.Uncontrolled != 1 || stats.ContinueFailures != 1 {
			t.Fatalf("stats %+v", stats)
		}
	})
	t.Run("retry and terminate", func(t *testing.T) {
		first := startOCS(t, "ocs1.test", silent)
		second := startOCS(t, "ocs2.test", func(ccr) reply { return reply{Grants: []Grant{grant(1_000, 0)}} })
		client := testClient(t, t.TempDir(), newControl(), FailureRetryAndTerminate, nil, first, second)
		stop := run(t, client)
		defer stop()
		deadline := time.Now().Add(5 * time.Second)
		for client.Stats().PeersReady != 2 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := initiate(client, Subscriber{Pseudonym: "k"}); err != nil {
			t.Fatal(err)
		}
		if seen := first.next(t); seen.Retransmitted {
			t.Fatal("the first attempt was marked retransmitted")
		}
		if seen := second.next(t); !seen.Retransmitted || seen.Number != 0 {
			t.Fatalf("failover request %+v", seen)
		}
		if stats := client.Stats(); stats.Failovers[requestInitial] != 1 {
			t.Fatalf("stats %+v", stats)
		}
	})
}

func TestCreditDeniedAndNotApplicable(t *testing.T) {
	for _, tc := range []struct {
		result uint32
		denied bool
	}{{resultCreditLimit, true}, {5030, true}, {resultNotApplicable, false}} {
		ocs := startOCS(t, "ocs.test", func(ccr) reply { return reply{Result: tc.result} })
		client := testClient(t, t.TempDir(), newControl(), FailureTerminate, nil, ocs)
		stop := run(t, client)
		result, err := initiate(client, Subscriber{Pseudonym: "k"})
		if tc.denied != errors.Is(err, ErrCreditDenied) || result.Charged {
			t.Fatalf("result %d: %+v %v", tc.result, result, err)
		}
		stop()
	}
}

// The journal (no identities) survives a restart: a CCR-U still unanswered
// at shutdown is retransmitted with the T flag, and a credit session whose
// PDN did not survive is terminated.
func TestRestartRetransmitsAndTerminates(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	updates := 0
	ocs := startOCS(t, "ocs.test", func(request ccr) reply {
		mu.Lock()
		defer mu.Unlock()
		if request.Kind == requestUpdate {
			updates++
			if updates == 1 {
				return reply{Silent: true}
			}
		}
		return reply{Grants: []Grant{grant(5_000, 1_000)}}
	})
	control := newControl()
	client := testClient(t, dir, control, FailureTerminate, nil, ocs)
	stop := run(t, client)
	if _, err := initiate(client, Subscriber{IMSI: testIMSI}); err != nil {
		t.Fatal(err)
	}
	initial := ocs.next(t)
	client.Commit(1)
	client.Usage(1, []usagereport.Report{report(QuotaURRBase, pfcp.UsageReportTriggerVolumeThreshold, 2_000, 2_000)})
	if lost := ocs.next(t); lost.Kind != requestUpdate || lost.Number != 1 || lost.Retransmitted {
		t.Fatalf("CCR-U %+v", lost)
	}
	stop() // within Tx: the CCR-U stays pending in the journal
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.gy"))
	if err != nil || bytes.Contains(raw, []byte(testIMSI)) {
		t.Fatalf("journal holds the IMSI or is missing: %v", err)
	}

	restarted := testClient(t, dir, control, FailureTerminate, []LivePDN{{CPSEID: 1, ChargingID: 0x01020304, APN: "internet"}}, ocs)
	stopRestarted := run(t, restarted)
	again := ocs.next(t)
	if again.Kind != requestUpdate || again.Number != 1 || !again.Retransmitted || again.SessionID != initial.SessionID ||
		again.Groups[100].Used.Input != 2_000 {
		t.Fatalf("retransmitted CCR-U %+v", again)
	}
	awaitQuota(t, control)
	stopRestarted()

	// Without the PDN, the credit session is terminated after a restart.
	gone := testClient(t, dir, newControl(), FailureTerminate, nil, ocs)
	stopGone := run(t, gone)
	defer stopGone()
	final := ocs.next(t)
	if final.Kind != requestTermination || final.Number != 2 || final.SessionID != initial.SessionID || final.Termination != terminationLinkBroken {
		t.Fatalf("CCR-T after restart %+v", final)
	}
}

// The peer must answer with the configured identity; another Origin-Host
// in a CCA is refused like any other failure.
func TestAnswerFromAnotherHostIsAFailure(t *testing.T) {
	ocs := startOCS(t, "ocs.test", func(ccr) reply { return reply{Grants: []Grant{grant(1, 0)}} })
	cfg := ocs.peer()
	cfg.PeerHost = "other.test"
	client, err := Open(Config{OriginHost: "pgw.test", OriginRealm: "pgw.realm", Peers: []diameter.Config{cfg},
		RatingGroups: map[string][]RatingGroupConfig{"internet": {{RatingGroup: 100}}}, Tx: 200 * time.Millisecond,
		JournalPath: filepath.Join(t.TempDir(), "gy"), JournalIdentity: []byte("x")}, newControl(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { client.Run(ctx); close(done) }()
	time.Sleep(200 * time.Millisecond)
	if _, err := initiate(client, Subscriber{Pseudonym: "k"}); err == nil {
		t.Fatal("credit from an unconfigured OCS identity")
	}
	cancel()
	<-done
	client.Close()
	_ = datatype.UTF8String("")
	_ = avp.SessionID
}

func TestGrantDimensionsSurvivePFCPProvisioning(t *testing.T) {
	c := &Client{}
	grants := c.quotas(&session{Groups: []*group{
		{URRID: 1, Grant: Grant{Units: Units{HasInput: true, Input: 45}}},
		{URRID: 2, Grant: Grant{Units: Units{HasTotal: true, Total: 0, HasInput: true, Input: 45}}},
		{URRID: 3, Blocked: true},
		{URRID: 4, Free: true},
		{URRID: 5, Grant: Grant{Units: Units{HasInput: true, Input: ^uint64(0), HasOutput: true, Output: 5}, VolumeThreshold: 10}},
	}}, nil)
	if !grants[0].HasUplink || grants[0].HasTotal || grants[0].Uplink != 45 ||
		!grants[1].HasUplink || !grants[1].HasTotal || grants[1].VolumeTotal != 0 ||
		!grants[2].HasTotal || grants[2].VolumeTotal != 0 || grants[2].Unlimited ||
		!grants[3].Unlimited || grants[3].HasVolume || grants[4].VolumeThreshold != ^uint64(0)-10 {
		t.Fatalf("incorrect grant dimensions or remaining-volume threshold: %+v", grants)
	}
}

func TestJournalRetransmissionWaitsForAssociation(t *testing.T) {
	cfg := diameter.Config{ApplicationID: ApplicationID}
	c := &Client{cfg: Config{Tx: 20 * time.Millisecond, FailureHandling: FailureTerminate}, transports: []*diameter.Transport{diameter.New(cfg, nil)}}
	_, _, err := c.exchange(context.Background(), &session{}, requestUpdate, 1, true, func(int) *diam.Message { return diam.NewRequest(diam.CreditControl, ApplicationID, nil) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("replayed request did not wait within Tx for CER/CEA: %v", err)
	}
}
