package gx

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestManagedSubscribedRollback(t *testing.T) {
	for _, mode := range []string{"settled", "active", "live-receipt", "wrong-request", "wrong-key", "other-pdn", "wrong-apn", "extra-gx", "missing-gx", "deleting", "missing-wal-receipt", "loss-pending", "release-pending", "wrong-catalog", "rate-pending", "capability-changed"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path, to := filepath.Join(dir, "policy"), filepath.Join(dir, "old-policy")
			cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.2:3868", AsyncRuleReports: true, UpdateAPNAMBR: true, ReportBearerLoss: true, SessionRelease: true}
			id := []byte("managed-rollback-test")
			p, err := Open(cfg, path, 1<<20, 8, id, nil)
			if err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			rate := gateway.APNRate{Uplink: 64000, Downlink: 128000}
			now := time.Now().UTC()
			cmd := session.SubscribedRateCommand{Sequence: 0x800051, CreatedAt: now.Add(-15 * time.Minute), Phase: session.RateFinished, RequestedUL: 64000, RequestedDL: 128000, RetainedUL: 64000, RetainedDL: 128000, GrantedUL: 64000, GrantedDL: 128000, Until: now.Add(-time.Minute)}
			owner := session.Session{ID: 15, State: session.StateActive, APN: "ims", GxSessionID: "pgw.test;01234567890123456789012345670003", RecentRateCommands: []session.SubscribedRateCommand{cmd}}
			other := session.Session{ID: 16, State: session.StateActive, APN: "internet", GxSessionID: "pgw.test;01234567890123456789012345670004"}
			key, err := subscribedKey(cmd.PolicyKey(owner.ID))
			must(err)
			b := binding{ID: owner.GxSessionID, APN: owner.APN}
			must(p.write(b))
			ordinary := rarReceipt{End: 23, Digest: make([]byte, 32), Expires: now.Add(time.Hour).Unix()}
			sibling := binding{ID: other.GxSessionID, APN: other.APN, Number: 9, Receipts: []rarReceipt{ordinary}}
			must(p.write(sibling))
			w := subscribedWork{Key: key, Before: rate, Requested: rate, Granted: rate, Stage: subApproved, End: 71}
			b.Number = 7
			b.Subscribed = &w
			must(p.write(b))
			w.Stage = subApplied
			w.Expires = now.Add(-time.Minute).Unix()
			b.Subscribed = nil
			b.SubscribedReceipts = []subscribedWork{w}
			if mode == "live-receipt" {
				b.SubscribedReceipts[0].Expires = now.Add(time.Minute).Unix()
			}
			if mode != "active" {
				must(p.write(b))
			}
			switch mode {
			case "loss-pending":
				b.Loss = &lossWork{Request: gateway.BearerLoss{PDN: owner.ID, EBI: 7, UserTEID: 23, Sequence: 0x800050, Peer: netip.MustParseAddrPort("127.0.0.4:2123"), Name: []byte("voice")}}
				must(p.write(b))
			case "release-pending":
				b.Release = &releaseWork{Cause: 1, End: 9, CreditEnd: 18}
				must(p.write(b))
			case "rate-pending":
				b.Rate = &rateWork{Stage: rateApply, Before: rate, Update: rate}
				must(p.write(b))
			case "capability-changed":
				cfg.UpdateAPNAMBR = false
			}
			sessions := []session.Session{owner, other}
			switch mode {
			case "wrong-key":
				sessions[0].RecentRateCommands[0].Sequence++
			case "wrong-request":
				sessions[0].RecentRateCommands[0].RequestedUL += 1000
			case "other-pdn":
				sessions[0].ID++
			case "wrong-apn":
				sessions[0].APN = "internet"
			case "extra-gx":
				sessions = sessions[:1]
			case "missing-gx":
				sessions[0].GxSessionID = "other"
			case "deleting":
				sessions[0].State = session.StateDeleting
			case "missing-wal-receipt":
				sessions[0].RecentRateCommands = nil
			case "wrong-catalog":
				sessions[0].DefaultRule.Owner = "unknown"
			}
			callback := false
			project := func() error {
				return WithPreSubscribedProjection(cfg, path, 1<<20, 8, id, sessions, func(write func(string) error) error {
					callback = true
					competing, err := openPeer(cfg, path, 1<<20, 8, id, nil, true)
					if err == nil {
						competing.Close()
						t.Fatal("Gx lock released before publication")
					}
					return write(to)
				})
			}
			if project() == nil || callback {
				t.Fatal("exported active writer")
			}
			must(p.Close())
			source, err := os.ReadFile(path)
			must(err)
			err = project()
			data, e := os.ReadFile(path)
			must(e)
			if sha256.Sum256(source) != sha256.Sum256(data) {
				t.Fatal("changed source journal")
			}
			if mode != "settled" {
				if err == nil || callback {
					t.Fatal("accepted unproven cohort")
				}
				if _, e := os.Stat(to); !os.IsNotExist(e) {
					t.Fatal("published incomplete projection")
				}
				return
			}
			must(err)
			check, e := openPeer(cfg, to, 1<<20, 8, id, nil, true)
			must(e)
			defer check.Close()
			old := check.bindings[b.ID]
			if old.hasSubscribed() || old.Number != 7 || !reflect.DeepEqual(check.bindings[sibling.ID], sibling) {
				t.Fatal("lost binding, CC sequence or independent RAR receipt")
			}
			if e := project(); e == nil {
				t.Fatal("overwrote existing result")
			}
		})
	}
}
