package pfcpclient

import (
	"context"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// LoadControl is the SGW-U's latest Load Control Information and, while it
// is valid, its Overload Control Information (TS 29.244 clauses 6.2.3.3 and
// 6.2.4.3).
type LoadControl struct {
	Known     bool  // an LCI was received on the current association
	Metric    uint8 // load, percent
	Reduction uint8 // requested signalling reduction, percent; 0 when not overloaded
}

type loadState struct {
	mu            sync.Mutex
	known         bool
	load          pfcp.LoadControl
	overload      pfcp.OverloadControl
	overloadKnown bool
	overloadUntil time.Time
}

// session sends a PFCP session-related request to the SGW-U and records any
// load or overload information its response carries.
func (c *Client) session(ctx context.Context, request pfcp.Message) (pfcp.Message, error) {
	if !c.config.LoadControl {
		return c.endpoint.Do(ctx, c.config.Remote, request)
	}
	c.mu.RLock()
	association := c.association
	c.mu.RUnlock()
	response, err := c.endpoint.Do(ctx, c.config.Remote, request)
	if err == nil {
		c.mu.RLock()
		if association != nil && c.association == association {
			c.load.observe(response.IEs, time.Now())
		}
		c.mu.RUnlock()
	}
	return response, err
}

// LoadControl returns what the SGW-U last reported about its load.
func (c *Client) LoadControl() LoadControl {
	return c.load.current(time.Now())
}

func (l *loadState) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.known, l.load = false, pfcp.LoadControl{}
	l.overloadKnown, l.overload, l.overloadUntil = false, pfcp.OverloadControl{}, time.Time{}
}

// observe keeps information whose sequence number is higher than the stored
// one (clauses 6.2.3.3.1 and 6.2.4.3.1). A restarted SGW-U may start lower;
// a new association resets the stored values. Malformed information is
// ignored: it is optional and never changes a session outcome.
func (l *loadState) observe(ies []pfcp.IE, now time.Time) {
	var lci, oci *pfcp.IE
	for i := range ies {
		switch ies[i].Type {
		case pfcp.IELoadControlInformation:
			lci = &ies[i]
		case pfcp.IEOverloadControlInformation:
			oci = &ies[i]
		}
	}
	if lci == nil && oci == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if lci != nil {
		if load, err := lci.LoadControl(); err == nil && (!l.known || int32(load.Sequence-l.load.Sequence) > 0) {
			l.load, l.known = load, true
		}
	}
	if oci != nil {
		if overload, err := oci.OverloadControl(); err == nil && (!l.overloadKnown || int32(overload.Sequence-l.overload.Sequence) > 0) {
			l.overload, l.overloadKnown = overload, true
			if overload.Validity < 0 {
				l.overloadUntil = time.Time{} // infinite
			} else {
				l.overloadUntil = now.Add(overload.Validity)
			}
		}
	}
}

func (l *loadState) current(now time.Time) LoadControl {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := LoadControl{Known: l.known, Metric: l.load.Metric}
	if l.overloadKnown && (l.overloadUntil.IsZero() || now.Before(l.overloadUntil)) {
		out.Reduction = l.overload.Reduction
	}
	return out
}
