package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Several SGW-Us per SGW-C (TS 23.214 clause 5.12.3, TS 29.244).
//
// The SGW-C allocates the SGW-U's F-TEIDs itself, so the S1-U and S5-U
// addresses of the SGW-U a PDN connection was placed on are in its durable
// state already: every bearer's SGWUAccess and SGWUCore. Those addresses name
// the SGW-U. No new state is recorded; every later PFCP operation for the PDN
// goes to the SGW-U that owns them, and a restart finds the same owner.

// UserPlaneSelection restricts and weighs the PDN connections one SGW-U
// takes (TS 23.214 clause 5.12.3: APN, UE location, static capacity and load).
type UserPlaneSelection struct {
	Name string
	// APNs this SGW-U serves; empty serves every APN.
	APNs []string
	// TACs and ENBIDs are the tracking areas and macro eNodeB IDs (ECGI
	// cell identity >> 8) this SGW-U is close to. A UE in one of them is
	// placed on such an SGW-U when one is available.
	TACs   []uint16
	ENBIDs []uint32
	// Capacity is the relative static capacity; 0 means 100.
	Capacity uint32
	// Drain stops new PDN connections on this SGW-U; existing ones stay.
	Drain bool
}

// UserPlaneConfig is one additional SGW-U.
type UserPlaneConfig struct {
	UserPlaneSelection
	AccessIP, CoreIP netip.Addr // its S1-U and S5-U GTP-U addresses
	Plane            UserPlane
}

// UserPlaneStatus is implemented by SGW-U clients that know their PFCP
// association and the load the SGW-U reported (pfcpclient.Client).
type UserPlaneStatus interface {
	Association() (pfcpclient.Association, bool)
	LoadControl() pfcpclient.LoadControl
}

// ErrNoUserPlane means no SGW-U can take a new PDN connection now.
var ErrNoUserPlane = errors.New("sgwc: no SGW-U available for this PDN connection")

type userPlane struct {
	UserPlaneConfig
	round      replay.Round
	current    int64 // smooth weighted round-robin state, guarded by userPlanes.mu
	selections atomic.Uint64
	// Failover (user_plane_failover.go): when the association was first
	// seen lost, whether a release pass has left nothing on it since, and
	// PDN connections released because of it.
	downSince        time.Time
	emptied          bool
	failoverReleases atomic.Uint64
	failoverFailures atomic.Uint64
}

func (p *userPlane) capacity() int64 {
	if p.Capacity == 0 {
		return 100
	}
	return int64(p.Capacity)
}

func (p *userPlane) restricted() bool { return len(p.TACs)+len(p.ENBIDs) > 0 }

func (p *userPlane) near(loc ueLocation) bool {
	return loc.hasTAC && slices.Contains(p.TACs, loc.tac) || loc.hasENB && slices.Contains(p.ENBIDs, loc.enb)
}

func (p *userPlane) serves(apn string) bool {
	return len(p.APNs) == 0 || slices.Contains(p.APNs, apn)
}

type userPlanes struct {
	list []*userPlane // [0] is the primary SGW-U
	byIP map[netip.Addr]*userPlane
	mu   sync.Mutex
}

func newUserPlanes(primary UserPlaneConfig, more []UserPlaneConfig) (*userPlanes, error) {
	if primary.Name == "" {
		primary.Name = "primary"
	}
	u := &userPlanes{byIP: make(map[netip.Addr]*userPlane)}
	names := make(map[string]bool)
	for index, c := range append([]UserPlaneConfig{primary}, more...) {
		c.AccessIP, c.CoreIP = c.AccessIP.Unmap(), c.CoreIP.Unmap()
		if c.Name == "" || names[c.Name] || strings.ContainsAny(c.Name, "\"\\\n") {
			return nil, fmt.Errorf("sgwc: SGW-U %d needs a unique name", index)
		}
		if c.Plane == nil || !pfcp.EndpointAddress(c.AccessIP) || !pfcp.EndpointAddress(c.CoreIP) {
			return nil, fmt.Errorf("sgwc: SGW-U %q needs a PFCP client and unicast S1-U and S5-U addresses", c.Name)
		}
		if index > 0 && (!pfcp.SameEndpointFamily(c.AccessIP, primary.AccessIP) || !pfcp.SameEndpointFamily(c.CoreIP, primary.CoreIP)) {
			return nil, fmt.Errorf("sgwc: SGW-U %q must use the primary SGW-U's address families", c.Name)
		}
		apns := make([]string, len(c.APNs))
		for i, apn := range c.APNs {
			apns[i] = strings.ToLower(strings.TrimSpace(apn))
		}
		c.APNs = apns
		p := &userPlane{UserPlaneConfig: c}
		for _, ip := range []netip.Addr{c.AccessIP, c.CoreIP} {
			if owner, taken := u.byIP[ip]; taken && owner != p {
				return nil, fmt.Errorf("sgwc: SGW-U %q reuses address %s of %q", c.Name, ip, owner.Name)
			}
			u.byIP[ip] = p
		}
		names[c.Name] = true
		u.list = append(u.list, p)
	}
	return u, nil
}

// owner returns the SGW-U whose S1-U or S5-U address is ip.
func (u *userPlanes) owner(ip netip.Addr) *userPlane { return u.byIP[ip.Unmap()] }

// of returns the SGW-U a PDN connection was placed on. With one SGW-U it is
// always that one, whatever addresses the PDN recorded, as before T7.
func (u *userPlanes) of(s session.Session) *userPlane {
	if len(u.list) == 1 {
		return u.list[0]
	}
	if b := defaultBearer(s); b.Default {
		return u.owner(b.SGWUAccess.IP)
	}
	for _, b := range s.Bearers {
		if p := u.owner(b.SGWUAccess.IP); p != nil {
			return p
		}
	}
	return nil
}

// validate requires, with several SGW-Us, every bearer of every recovered
// PDN to belong to one configured SGW-U, so no PDN is replayed to an SGW-U
// that does not own its tunnel addresses (for example after an SGW-U was
// removed from the configuration while it still had PDN connections). With
// one SGW-U nothing changes; the state identity already pins its addresses.
func (u *userPlanes) validate(sessions []session.Session) error {
	if len(u.list) == 1 {
		return nil
	}
	for _, s := range sessions {
		owner := u.of(s)
		if owner == nil {
			return errors.New("sgwc: a recovered PDN is on an SGW-U absent from the configuration; restore that SGW-U or drain its PDNs with the previous configuration")
		}
		for _, b := range s.Bearers {
			for _, ip := range []netip.Addr{b.SGWUAccess.IP, b.SGWUCore.IP} {
				if ip.IsValid() && u.owner(ip) != owner {
					return fmt.Errorf("sgwc: a recovered PDN spans SGW-U %q and address %s", owner.Name, ip)
				}
			}
		}
	}
	return nil
}

// ueLocation is the UE's E-UTRAN location from Create Session (TS 29.274
// clause 8.21, as a TS 29.061 clause 16.4.7.2 geographic value).
type ueLocation struct {
	tac            uint16
	enb            uint32
	hasTAC, hasENB bool
}

func locationOf(request gtpv2.Message) ueLocation {
	var loc ueLocation
	uli, ok := request.Find(gtpv2.IEULI, 0)
	if !ok {
		return loc
	}
	value := uli.InitialEUTRANLocation()
	var tai, ecgi []byte
	switch {
	case len(value) == 6 && value[0] == 128:
		tai = value[1:]
	case len(value) == 8 && value[0] == 129:
		ecgi = value[1:]
	case len(value) == 13 && value[0] == 130:
		tai, ecgi = value[1:6], value[6:]
	}
	if len(tai) == 5 {
		loc.tac, loc.hasTAC = uint16(tai[3])<<8|uint16(tai[4]), true
	}
	if len(ecgi) == 7 {
		eci := uint32(ecgi[3]&0x0f)<<24 | uint32(ecgi[4])<<16 | uint32(ecgi[5])<<8 | uint32(ecgi[6])
		loc.enb, loc.hasENB = eci>>8, true
	}
	return loc
}

// choose picks the SGW-U for a new PDN connection (TS 23.214 clause 5.12.3):
// among associated SGW-Us that serve the APN, prefer those near the UE, else
// those without location restrictions, else any; weigh each by static
// capacity, reported load and requested overload reduction (TS 29.244
// clauses 6.2.3 and 6.2.4); spread with smooth weighted round robin. An
// SGW-U asking for a 100 % reduction takes none. With one SGW-U, it is
// always chosen, as before.
func (u *userPlanes) choose(apn string, loc ueLocation) (*userPlane, error) {
	if len(u.list) == 1 {
		return u.list[0], nil
	}
	type candidate struct {
		plane  *userPlane
		weight int64
		load   uint8
	}
	var all []candidate
	for _, p := range u.list {
		if p.Drain || !p.serves(apn) {
			continue
		}
		var load, reduction uint8
		if status, ok := p.Plane.(UserPlaneStatus); ok {
			if _, associated := status.Association(); !associated {
				continue
			}
			lc := status.LoadControl()
			load, reduction = lc.Metric, lc.Reduction
		}
		if reduction >= 100 {
			continue
		}
		weight := p.capacity() * int64(100-load) * int64(100-reduction)
		all = append(all, candidate{plane: p, weight: weight, load: load})
	}
	keep := func(match func(*userPlane) bool) []candidate {
		var out []candidate
		for _, c := range all {
			if match(c.plane) {
				out = append(out, c)
			}
		}
		return out
	}
	if near := keep(func(p *userPlane) bool { return p.near(loc) }); len(near) > 0 {
		all = near
	} else if open := keep(func(p *userPlane) bool { return !p.restricted() }); len(open) > 0 {
		all = open
	}
	if len(all) == 0 {
		return nil, ErrNoUserPlane
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var total int64
	var best *candidate
	for i := range all {
		c := &all[i]
		total += c.weight
		c.plane.current += c.weight
		if best == nil || c.plane.current > best.plane.current {
			best = c
		}
	}
	if total == 0 {
		// Every candidate reports full load: take the least loaded.
		for i := range all {
			if all[i].load < best.load {
				best = &all[i]
			}
		}
	}
	best.plane.current -= total
	best.plane.selections.Add(1)
	return best.plane, nil
}

// planeRouter sends each PFCP operation to the SGW-U that owns the session's
// local tunnel addresses.
type planeRouter struct{ planes *userPlanes }

func (r planeRouter) plane(ip netip.Addr) (UserPlane, error) {
	if p := r.planes.owner(ip); p != nil {
		return p.Plane, nil
	}
	return nil, fmt.Errorf("sgwc: no SGW-U owns %s", ip)
}

func (r planeRouter) Establish(ctx context.Context, plan pfcpclient.Establishment) (pfcpclient.Session, error) {
	up, err := r.plane(plan.AccessLocal.IP)
	if err != nil {
		return pfcpclient.Session{}, err
	}
	return up.Establish(ctx, plan)
}

func (r planeRouter) ActivateDownlink(ctx context.Context, s *pfcpclient.Session, t pfcpclient.Tunnel) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.ActivateDownlink(ctx, s, t)
}

func (r planeRouter) DeactivateDownlink(ctx context.Context, s *pfcpclient.Session) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.DeactivateDownlink(ctx, s)
}

func (r planeRouter) DropBufferedPackets(ctx context.Context, s pfcpclient.Session) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.DropBufferedPackets(ctx, s)
}

func (r planeRouter) AddBearer(ctx context.Context, s *pfcpclient.Session, plan pfcpclient.BearerPlan) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.AddBearer(ctx, s, plan)
}

func (r planeRouter) ActivateBearer(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs, t pfcpclient.Tunnel) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.ActivateBearer(ctx, s, rules, t)
}

func (r planeRouter) SwitchBearer(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs, t pfcpclient.Tunnel) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.SwitchBearer(ctx, s, rules, t)
}

func (r planeRouter) DeactivateBearer(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.DeactivateBearer(ctx, s, rules)
}

func (r planeRouter) UpdateBearerQoS(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs, qci, arp uint8, capable, vulnerable bool, ul, dl uint64, guarantee ...pfcpclient.Bitrate) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.UpdateBearerQoS(ctx, s, rules, qci, arp, capable, vulnerable, ul, dl, guarantee...)
}

func (r planeRouter) RemoveBearer(ctx context.Context, s *pfcpclient.Session, rules pfcpclient.RuleIDs) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.RemoveBearer(ctx, s, rules)
}

func (r planeRouter) Delete(ctx context.Context, s pfcpclient.Session) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	return up.Delete(ctx, s)
}

func (r planeRouter) Probe(ctx context.Context, s pfcpclient.Session) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	prober, ok := up.(sessionProber)
	if !ok {
		return errors.New("SGW-U client cannot probe sessions")
	}
	return prober.Probe(ctx, s)
}

func (r planeRouter) AddForwarding(ctx context.Context, s *pfcpclient.Session, tunnels []pfcpclient.Forwarding) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	plane, ok := up.(forwardingPlane)
	if !ok {
		return errors.New("SGW-U client cannot forward")
	}
	return plane.AddForwarding(ctx, s, tunnels)
}

func (r planeRouter) RemoveForwarding(ctx context.Context, s *pfcpclient.Session, tunnels []pfcpclient.Forwarding) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	plane, ok := up.(forwardingPlane)
	if !ok {
		return errors.New("SGW-U client cannot forward")
	}
	return plane.RemoveForwarding(ctx, s, tunnels)
}

func (r planeRouter) DeactivateBearers(ctx context.Context, s *pfcpclient.Session, bearers []pfcpclient.RuleIDs) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	if batch, ok := up.(interface {
		DeactivateBearers(context.Context, *pfcpclient.Session, []pfcpclient.RuleIDs) error
	}); ok {
		return batch.DeactivateBearers(ctx, s, bearers)
	}
	for _, rules := range bearers {
		if err := up.DeactivateBearer(ctx, s, rules); err != nil {
			return err
		}
	}
	return nil
}

func (r planeRouter) SetNotificationDelay(ctx context.Context, s pfcpclient.Session, delay time.Duration) error {
	up, err := r.plane(s.AccessLocal.IP)
	if err != nil {
		return err
	}
	updater, ok := up.(barDelayUpdater)
	if !ok {
		return errors.New("SGW-U client cannot update the notification delay")
	}
	return updater.SetNotificationDelay(ctx, s, delay)
}

// accessIP and coreIP are the S1-U and S5-U addresses of the SGW-U PDN s is
// on; with one SGW-U they are the configured ones, as before.
func (g *Gateway) accessIP(s session.Session) netip.Addr {
	if p := g.planes.of(s); p != nil {
		return p.AccessIP
	}
	return g.config.SGWUAccessIP
}

func (g *Gateway) coreIP(s session.Session) netip.Addr {
	if p := g.planes.of(s); p != nil {
		return p.CoreIP
	}
	return g.config.SGWUCoreIP
}

// UserPlaneState is one SGW-U as the gateway sees it, for telemetry.
type UserPlaneState struct {
	Name             string
	Sessions         uint64
	Selections       uint64
	FailoverReleases uint64
	FailoverFailures uint64
}

// UserPlaneStates counts PDN connections and new placements per SGW-U.
func (g *Gateway) UserPlaneStates() []UserPlaneState {
	out := make([]UserPlaneState, len(g.planes.list))
	index := make(map[*userPlane]int, len(g.planes.list))
	for i, p := range g.planes.list {
		out[i] = UserPlaneState{Name: p.Name, Selections: p.selections.Load(), FailoverReleases: p.failoverReleases.Load(), FailoverFailures: p.failoverFailures.Load()}
		index[p] = i
	}
	for _, s := range g.store.Snapshot() {
		if p := g.planes.of(s); p != nil {
			out[index[p]].Sessions++
		}
	}
	return out
}

// UserPlaneSessions is the reconciliation view of one SGW-U: its replay
// loop replays only the PDN connections placed on it.
func (g *Gateway) UserPlaneSessions(name string) (replay.Sessions, bool) {
	for _, p := range g.planes.list {
		if p.Name == name {
			return planeSessions{g: g, plane: p}, true
		}
	}
	return nil, false
}

type planeSessions struct {
	g     *Gateway
	plane *userPlane
}

func (s planeSessions) BeginReconciliation() {
	var ids []uint64
	for _, current := range s.g.store.Snapshot() {
		if s.g.planes.of(current) == s.plane {
			ids = append(ids, current.ID)
		}
	}
	s.plane.round.Begin(ids)
}

func (s planeSessions) ReplayPending(ctx context.Context) (replay.Progress, error) {
	progress, err := s.plane.round.Run(ctx, s.g.config.ReconcileWorkers, s.g.replaySession)
	if replayed := progress.Replayed + progress.Present; replayed > 0 {
		s.g.emit(Event{Severity: "info", Procedure: "reconciliation", Message: fmt.Sprintf("replayed %d sessions to SGW-U %s (%d already present), %d still pending", replayed, s.plane.Name, progress.Present, progress.Pending)})
	}
	if err != nil {
		return progress, fmt.Errorf("SGW-U %s replay: %w", s.plane.Name, err)
	}
	return progress, nil
}

func (s planeSessions) ReconciliationCompleted() {
	s.plane.round.Complete()
	if s.g.mmeDelay != nil {
		s.g.mmeDelay.afterReplay()
	}
}
