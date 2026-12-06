package pfcpserver

import (
	"net/netip"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Load and overload control (TS 29.244 clauses 6.2.3 and 6.2.4). With
// Config.LoadControl, the SGW-U adds Load Control Information to each PFCP
// Session Establishment, Modification and Deletion Response towards an SGW-C
// that announced LOAD in CP Function Features, and Overload Control
// Information towards one that announced OVRL while it is overloaded.
//
// The load is the share of the session capacity in use (rules.Store
// capacity, max_sessions), in steps of 5 % so that small variations are not
// advertised (clause 6.2.3.3.2.2). From 90 % the SGW-U is overloaded and asks
// for a signalling reduction of 50 % at 90 % up to 100 % when full, valid for
// one minute and tied to its Node ID (AOCI).
const (
	loadStep          = 5
	overloadFrom      = 90
	overloadValidity  = time.Minute
	reductionPerPoint = 5 // reduction = (load - 80) * 5
)

type loadReporter struct {
	mu         sync.Mutex
	features   map[netip.Addr]uint8 // CP Function Features octet 5 per SGW-C
	metric     uint8
	reduction  uint8
	loadSeq    uint32
	overSeq    uint32
	sequenceAt bool
	// overloadChanged tracks the issue time of the current OCI sequence,
	// including an explicit end-of-overload report.
	overloadChanged time.Time
}

// recordCPFeatures keeps the LOAD and OVRL announcement of the SGW-C
// association being set up.
func (s *Server) recordCPFeatures(peer netip.Addr, request pfcp.Message) {
	var octet uint8
	if ie, ok := request.Find(pfcp.IECPFunctionFeatures); ok {
		octet, _ = ie.CPFunctionFeatures()
	}
	s.load.mu.Lock()
	if s.load.features == nil {
		s.load.features = make(map[netip.Addr]uint8)
	}
	s.load.features[peer] = octet
	s.load.mu.Unlock()
}

// LoadControl returns the advertised load and overload reduction metrics.
func (s *Server) LoadControl() (metric, reduction uint8) {
	s.load.mu.Lock()
	defer s.load.mu.Unlock()
	return s.load.metric, s.load.reduction
}

func (s *Server) currentLoad() (metric, reduction uint8) {
	capacity := s.store.Capacity()
	if capacity <= 0 {
		return 0, 0
	}
	percent := min(100, s.store.Len()*100/capacity)
	metric = uint8(percent / loadStep * loadStep)
	if metric >= overloadFrom {
		reduction = min(100, (metric-80)*reductionPerPoint)
	}
	return metric, reduction
}

// updateOverload runs under the reporter lock. A duplicate OCI cannot extend
// the receiver's timer (TS 29.244 clause 6.2.4.3.2.1). Publish a fresh sequence
// on the first session response after half the advertised validity has elapsed.
func (l *loadReporter) updateOverload(reduction uint8, now time.Time) bool {
	renew := reduction != 0 && now.Sub(l.overloadChanged) >= overloadValidity/2
	if reduction != l.reduction || renew {
		l.overSeq++
		l.reduction = reduction
		l.overloadChanged = now
	}
	return reduction != 0 || !l.overloadChanged.IsZero() && now.Sub(l.overloadChanged) < overloadValidity
}

// withLoadControl adds LCI and OCI to session response m for peer.
func (s *Server) withLoadControl(peer netip.Addr, m *pfcp.Message) *pfcp.Message {
	if !s.config.LoadControl || m == nil {
		return m
	}
	s.load.mu.Lock()
	metric, reduction := s.currentLoad()
	features := s.load.features[peer]
	if !s.load.sequenceAt {
		// A restarted SGW-U must not reuse lower sequence numbers than it
		// sent before (clause 6.2.3.3.2.1): start from the start time.
		s.load.loadSeq = uint32(s.config.StartedAt.Unix())
		s.load.overSeq = s.load.loadSeq
		s.load.sequenceAt = true
		s.load.metric = metric
	}
	if metric != s.load.metric {
		s.load.loadSeq++
		s.load.metric = metric
	}
	sendOverload := s.load.updateOverload(reduction, time.Now())
	loadSeq, overSeq := s.load.loadSeq, s.load.overSeq
	s.load.mu.Unlock()
	if features&pfcp.CPFeatureLoad != 0 {
		if ie, err := pfcp.NewLoadControlIE(pfcp.LoadControl{Sequence: loadSeq, Metric: metric}); err == nil {
			m.IEs = append(m.IEs, ie)
		}
	}
	if features&pfcp.CPFeatureOverload != 0 && sendOverload {
		if ie, err := pfcp.NewOverloadControlIE(pfcp.OverloadControl{Sequence: overSeq, Reduction: reduction, Validity: overloadValidity, AssociateWithNode: true}); err == nil {
			m.IEs = append(m.IEs, ie)
		}
	}
	return m
}
