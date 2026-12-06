package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	pgw "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	sgw "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

func TestReleaseAWitnessRequiresExactOwnershipAndPolicy(t *testing.T) {
	ip := netip.MustParseAddr
	now := time.Now()
	src := config.SGWC{ProcedureTimeout: "2s", S5Advertise: "127.1.2.3", S11Advertise: "127.1.2.4", AllowedMME: []string{"127.1.2.5"}, PGWControl: "127.1.2.7:2123", SGWUCoreIP: "127.1.2.8", SGWUAccessIP: "127.1.2.9", SubscriberSalt: "fixture-only"}
	cfg := config.PGWC{S5Advertise: "127.1.2.6", S5Listen: "127.1.2.7:2123", PGWUUserIP: "127.1.2.10", UEPoolPrefix: "10.22.0.0/24", AllowedSGW: []string{src.S5Advertise}, SubscriberSalt: src.SubscriberSalt, APN: "internet", APNProfiles: []config.PGWCAPNProfile{{APN: "internet"}}, APNAMBRUplinkBPS: 64000, APNAMBRDownlinkBPS: 256000}
	b := sgw.Bearer{EBI: 5, Default: true, QCI: 9, ARP: 8, UplinkMBR: 128000, DownlinkMBR: 256000, SGWUAccess: sgw.FTEID{TEID: 2, IP: ip(src.SGWUAccessIP)}, SGWUCore: sgw.FTEID{TEID: 3, IP: ip(src.SGWUCoreIP)}, PGWUser: sgw.FTEID{TEID: 4, IP: ip(cfg.PGWUUserIP)}}
	s := sgw.Session{PDNType: 1, APN: "internet", SubscriberKey: "opaque", CreatedAt: now, S5Control: sgw.FTEID{TEID: 5, IP: ip(src.S5Advertise)}, S11Control: sgw.FTEID{TEID: 6, IP: ip(src.S11Advertise)}, MMEControl: sgw.FTEID{TEID: 7, IP: ip(src.AllowedMME[0])}, PGWControl: sgw.FTEID{TEID: 8, IP: ip(cfg.S5Advertise)}}
	p := pgw.Session{UEIPv4: ip("10.22.0.13"), Revision: 1, CreatedAt: now.Add(-time.Millisecond), State: pgw.StateActive, SubscriberKey: s.SubscriberKey, APN: s.APN, EBI: b.EBI, QCI: b.QCI, ARP: b.ARP, SGWControl: pgw.FTEID(s.S5Control), PGWControl: pgw.FTEID(s.PGWControl), SGWUser: pgw.FTEID(b.SGWUCore), PGWUser: pgw.FTEID(b.PGWUser), APNAMBRUplinkBPS: 64000, APNAMBRDownlinkBPS: 256000}
	for _, mode := range []string{"proven", "legitimate-mbr", "partial-legitimate", "missing-tunnel", "no-pgw-origin", "different-apn", "different-ebi", "different-control", "different-source-user", "different-dest-user", "missing", "duplicate", "different-owner", "different-salt", "wrong-route", "route-required", "withdrawn-pgw", "different-pgw-control", "other-sgw", "out-of-pool", "other-family", "future", "late", "updated", "gbr", "different-arp", "different-qci", "lower-policy", "gx", "duplicate-profile", "pending"} {
		t.Run(mode, func(t *testing.T) {
			source, pgwcfg, sp, pb, bearer := src, cfg, s, p, b
			switch mode {
			case "legitimate-mbr":
				pb.UplinkMBR, pb.DownlinkMBR = bearer.UplinkMBR, bearer.DownlinkMBR
			case "partial-legitimate":
				pb.UplinkMBR = bearer.UplinkMBR
			case "missing-tunnel":
				bearer.SGWUAccess.TEID = 0
			case "different-apn":
				pb.APN = "ims"
			case "different-ebi":
				pb.EBI++
			case "different-control":
				pb.SGWControl.TEID++
			case "different-source-user":
				pb.SGWUser.TEID++
			case "different-dest-user":
				pb.PGWUser.TEID++
			case "different-owner":
				sp.SubscriberKey = "other"
			case "different-salt":
				pgwcfg.SubscriberSalt = "other"
			case "route-required":
				source.RequireExplicitPGWRoute = true
			case "withdrawn-pgw":
				source.AllowedPGWControlPeers = []string{"127.1.3.4"}
			case "different-pgw-control":
				pb.PGWControl.TEID++
			case "wrong-route":
				source.PGWControl = "127.1.3.3:2123"
			case "other-sgw":
				pgwcfg.AllowedSGW = []string{"127.1.3.3"}
			case "out-of-pool":
				pb.UEIPv4 = ip("10.23.0.13")
			case "other-family":
				sp.PDNType = 2
			case "future":
				pb.CreatedAt = sp.CreatedAt.Add(time.Second)
			case "late":
				pb.CreatedAt = sp.CreatedAt.Add(-time.Hour)
			case "updated":
				pb.Revision = 2
			case "gbr":
				pb.UplinkGBR = 64000
			case "different-arp":
				pb.ARP++
			case "different-qci":
				pb.QCI = 5
			case "lower-policy":
				pb.APNAMBRUplinkBPS = 32000
			case "gx":
				pb.GxSessionID = "test-binding"
			case "duplicate-profile":
				pgwcfg.APNProfiles = append(pgwcfg.APNProfiles, config.PGWCAPNProfile{APN: "ims"})
			case "pending":
				pb.State = pgw.StateDeleting
			}
			w := legacyRateWitness{&pgwcfg, pb, mode != "no-pgw-origin"}
			idx := legacyRateIndex{sp.PGWControl: {w}}
			if mode == "missing" {
				delete(idx, sp.PGWControl)
			} else if mode == "duplicate" {
				idx[sp.PGWControl] = append(idx[sp.PGWControl], w)
			}
			changed, ok := idx.choose(source, sp, bearer)
			if changed != (mode == "proven") || ok != (mode == "proven" || mode == "legitimate-mbr") {
				t.Fatal("unexpected decision", changed, ok)
			}
		})
	}
}
