package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	pgw "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	sgw "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

const releaseAProducer = "f66d765b585f4ec27271cc88286195965ddb3aac"

type legacyRateManifest struct {
	Release   string `json:"release"`
	SGWSHA256 string `json:"sgw_sha256"`
	PGWs      []struct {
		Config string `json:"config"`
		SHA256 string `json:"sha256"`
	} `json:"pgws"`
}
type legacyRateWitness struct {
	cfg      *config.PGWC
	row      pgw.Session
	original bool
}
type legacyRateIndex map[sgw.FTEID][]legacyRateWitness

func exportLegacyRates(sgwConfig, manifestPath, destination string) (sgw.LegacyRateCounts, error) {
	var cnt sgw.LegacyRateCounts
	bad := errors.New("invalid reference inputs for the stopped default-rate export")
	input, err := os.Open(manifestPath)
	if err != nil {
		return cnt, bad
	}
	defer input.Close()
	dec := json.NewDecoder(input)
	dec.DisallowUnknownFields()
	var m legacyRateManifest
	if dec.Decode(&m) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || m.Release != releaseAProducer || len(m.PGWs) == 0 || !validWALDigest(m.SGWSHA256) {
		return cnt, bad
	}
	src, err := config.LoadSGWC(sgwConfig)
	if err != nil || src.StateFile == "" || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return cnt, bad
	}
	srcID, err := sgwcStateIdentity(src)
	if err != nil {
		return cnt, bad
	}
	seen := map[string]bool{src.StateFile: true, destination: true}
	type authority struct {
		config   config.PGWC
		digest   string
		identity []byte
	}
	witnesses := make([]authority, 0, len(m.PGWs))
	for _, input := range m.PGWs {
		if !filepath.IsAbs(input.Config) || !validWALDigest(input.SHA256) {
			return cnt, bad
		}
		p, err := config.LoadPGWC(input.Config)
		if err != nil || p.StateFile == "" || seen[p.StateFile] {
			return cnt, bad
		}
		seen[p.StateFile] = true
		id, err := config.PGWCStateIdentity(p)
		if err != nil {
			return cnt, bad
		}
		witnesses = append(witnesses, authority{p, input.SHA256, id})
	}
	index := make(legacyRateIndex)
	var hold func(int) error
	hold = func(i int) error {
		if i == len(witnesses) {
			var err error
			cnt, err = sgw.ExportReleaseADefaultRates(src.StateFile, destination, src.StateWALMaxBytes, srcID, m.SGWSHA256,
				func(s sgw.Session, b sgw.Bearer) (bool, bool) { return index.choose(src, s, b) })
			return err
		}
		p := &witnesses[i]
		return pgw.WithReleaseARateWitness(p.config.StateFile, p.config.StateWALMaxBytes, p.identity, p.digest, func(rows []pgw.Session, creates map[uint64]bool) error {
			for _, row := range rows {
				key := sgw.FTEID(row.PGWControl)
				index[key] = append(index[key], legacyRateWitness{&p.config, row, creates[row.ID]})
			}
			return hold(i + 1)
		})
	}
	err = hold(0)
	if err != nil && !errors.Is(err, sgw.ErrLegacyRateUnproven) {
		return cnt, errors.New("stopped reference journal, provenance, owner lock or destination validation failed")
	}
	return cnt, err
}

func validWALDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == strings.ToLower(s)
}

func (idx legacyRateIndex) choose(src config.SGWC, s sgw.Session, b sgw.Bearer) (bool, bool) {
	matches := idx[s.PGWControl]
	if len(matches) != 1 || !b.Default {
		return false, false
	}
	witness := matches[0]
	p, c := witness.row, witness.cfg
	if !referenceRoute(src, c, s) || !sameRetainedBearer(src, c, s, p, b) || !referencePAA(c, p, s.PDNType) {
		return false, false
	}

	if b.UplinkMBR == p.UplinkMBR && b.DownlinkMBR == p.DownlinkMBR {
		return false, true
	}
	// No policy change can be established using matching rates alone. In
	// the static f66d path PGW revision 1 is exactly its immutable received
	// Create; cap requests are sent separately in that same S5 transaction.
	delta := s.CreatedAt.Sub(p.CreatedAt)
	timeout, err := time.ParseDuration(src.ProcedureTimeout)
	if !witness.original || err != nil || timeout <= 0 || delta < 0 || delta/2 > timeout || p.Revision != 1 || !referenceStaticPolicy(c, p) {
		return false, false
	}
	if p.QCI < 5 || p.QCI > 9 || p.UplinkMBR != 0 || p.DownlinkMBR != 0 || p.UplinkGBR != 0 || p.DownlinkGBR != 0 || b.UplinkMBR == 0 || b.DownlinkMBR == 0 {
		return false, false
	}
	if p.APNAMBRUplinkBPS != legacyCeiling(b.UplinkMBR, c.APNAMBRUplinkBPS) || p.APNAMBRDownlinkBPS != legacyCeiling(b.DownlinkMBR, c.APNAMBRDownlinkBPS) {
		return false, false
	}
	return true, true
}

func referenceRoute(src config.SGWC, c *config.PGWC, s sgw.Session) bool {
	route := src.PGWControl
	explicit := false
	for _, r := range src.PGWRoutes {
		if r.APN == s.APN {
			route = r.Address
			explicit = true
			break
		}
	}
	if src.RequireExplicitPGWRoute && !explicit {
		return false
	}
	if len(src.AllowedPGWControlPeers) > 0 && !slices.Contains(src.AllowedPGWControlPeers, s.PGWControl.IP.String()) {
		return false
	}
	return route == c.S5Listen && s.PGWControl.IP.String() == c.S5Advertise && s.S5Control.IP.String() == src.S5Advertise &&
		s.S11Control.IP.String() == src.S11Advertise && slices.Contains(src.AllowedMME, s.MMEControl.IP.String()) && slices.Contains(c.AllowedSGW, src.S5Advertise)
}

func sameRetainedBearer(src config.SGWC, c *config.PGWC, s sgw.Session, p pgw.Session, b sgw.Bearer) bool {
	for _, endpoint := range []sgw.FTEID{s.MMEControl, s.S11Control, s.S5Control, s.PGWControl, b.SGWUAccess, b.SGWUCore, b.PGWUser} {
		if endpoint.TEID == 0 || !endpoint.IP.Is4() {
			return false
		}
	}
	return pgw.FTEID(s.PGWControl) == p.PGWControl && pgw.FTEID(s.S5Control) == p.SGWControl &&
		pgw.FTEID(b.SGWUCore) == p.SGWUser && pgw.FTEID(b.PGWUser) == p.PGWUser &&
		b.SGWUAccess.IP.String() == src.SGWUAccessIP && b.SGWUCore.IP.String() == src.SGWUCoreIP &&
		src.SubscriberSalt != "" && src.SubscriberSalt == c.SubscriberSalt && s.SubscriberKey == p.SubscriberKey && s.APN == p.APN && s.APN == c.APN &&
		s.Relocation == "" && p.State == pgw.StateActive && b.EBI == p.EBI && b.QCI == p.QCI && b.ARP == p.ARP && b.UplinkGBR == p.UplinkGBR && b.DownlinkGBR == p.DownlinkGBR
}

func referenceStaticPolicy(c *config.PGWC, p pgw.Session) bool {
	return c.Gx == nil && p.GxSessionID == "" && len(c.APNProfiles) == 1 && p.Switch == nil &&
		p.RateCommand == nil && len(p.RecentRateCommands) == 0 && p.BearerCommand == nil && len(p.LastCommands) == 0 &&
		p.DefaultRule == (pgw.DefaultRule{}) && p.ChargingID == 0 && len(p.DedicatedBearers) == 0 && p.SGWCommandSender.TEID == 0 && !p.GxDefaultPreemption.Recorded
}

func legacyCeiling(requested, ceiling uint64) uint64 {
	if ceiling == 0 {
		return requested
	}
	return min(ceiling, requested)
}

func referencePAA(c *config.PGWC, p pgw.Session, pdn uint8) bool {
	have4, have6 := p.UEIPv4.Is4(), p.UEIPv6Prefix.IsValid()
	if (pdn == 1 || pdn == 3) != have4 || (pdn == 2 || pdn == 3) != have6 || !have4 && !have6 {
		return false
	}
	up, v4, v6 := c.PGWUUserIP, c.UEPoolPrefix, c.UEIPv6PoolPrefix
	if len(c.Workers) > 0 {
		found := false
		for _, w := range c.Workers {
			if p.PGWUser.IP.String() == w.PGWUUserIP {
				up, v4, v6 = w.PGWUUserIP, w.UEPoolPrefix, w.UEIPv6PoolPrefix
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if p.PGWUser.IP.String() != up {
		return false
	}
	if have4 {
		prefix, err := netip.ParsePrefix(v4)
		if err != nil || !prefix.Contains(p.UEIPv4) {
			return false
		}
	}
	if have6 {
		prefix, err := netip.ParsePrefix(v6)
		if err != nil || !prefix.Contains(p.UEIPv6Prefix.Addr()) || prefix.Bits() > p.UEIPv6Prefix.Bits() {
			return false
		}
	}
	return true
}
