package gateway

import (
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Subscriber trace (TS 32.422 clause 4.2.2, TS 29.274 Trace Session
// Activation and Deactivation, message types 71 and 72). The MME activates a trace for a UE
// with Trace Session Activation, or with a Trace Information IE in Create
// Session Request, and ends it with Trace Session Deactivation. When the
// trace covers the SGW, this SGW records the UE's S11 and S5 messages that
// the List of Interfaces selects; when it covers the PDN GW, the activation
// is forwarded to each PGW. Records carry no subscriber identity (see
// internal/tracing).

// traceSession handles Trace Session Activation and Deactivation. Both are
// one-way messages: nothing is answered.
func (g *Gateway) traceSession(peer netip.AddrPort, request gtpv2.Message) {
	if g.tracer == nil {
		g.counters.rejected.Add(1)
		return
	}
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 || contexts[len(contexts)-1].MMEControl.IP.Unmap() != peer.Addr().Unmap() {
		g.reject("trace", peer, "trace for an unknown S11 context")
		return
	}
	forward := []gtpv2.IE{}
	if request.Header.MessageType == gtpv2.MessageTraceSessionActivation {
		ie, ok := request.Find(gtpv2.IETraceInformation, 0)
		job, err := ie.TraceInformation()
		if !ok || err != nil {
			g.reject("trace", peer, "invalid Trace Information")
			return
		}
		g.counters.traceActivations.Add(1)
		if job.TracesSGW() {
			g.traces.Start(request.Header.TEID, job)
		}
		if !job.TracesPGW() {
			return
		}
		forward = append(forward, ie)
		if imsi, ok := request.Find(gtpv2.IEIMSI, 0); ok {
			forward = append(forward, imsi)
		}
	} else {
		ie, ok := request.Find(gtpv2.IETraceReference, 0)
		reference, err := ie.TraceReference()
		if !ok || err != nil {
			g.reject("trace", peer, "invalid Trace Reference")
			return
		}
		g.counters.traceDeactivations.Add(1)
		if job, stopped := g.traces.Stop(request.Header.TEID, &reference); stopped {
			g.tracer.End(job.Reference)
		}
		forward = append(forward, ie)
	}
	for _, pdn := range contexts {
		message := gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: request.Header.MessageType, TEID: pdn.PGWControl.TEID},
			IEs:    append([]gtpv2.IE(nil), forward...),
		}
		if err := g.s5.Notify(g.pgwControlForAPN(pdn.APN), message); err != nil {
			g.emit(Event{Severity: "warning", Procedure: "trace", Subscriber: pdn.SubscriberKey, Message: "trace change not sent to the PGW: " + err.Error()})
		}
	}
}

// traceS11 records a traced UE's S11 request and this SGW's answer. A Create
// Session Request that carries Trace Information starts the trace.
func (g *Gateway) traceS11(request gtpv2.Message, response *gtpv2.Message) {
	if g.tracer == nil {
		return
	}
	s11 := request.Header.TEID
	if request.Header.MessageType == gtpv2.MessageCreateSessionRequest && response != nil {
		if ie, ok := request.Find(gtpv2.IETraceInformation, 0); ok {
			cause, causeErr := messageCause(*response)
			sender, senderOK := response.Find(gtpv2.IEFTEID, 0)
			fteid, fteidErr := sender.FTEID()
			if job, err := ie.TraceInformation(); err == nil && causeErr == nil && cause == gtpv2.CauseRequestAccepted && senderOK && fteidErr == nil && job.TracesSGW() {
				s11 = fteid.TEID
				if _, active := g.traces.Get(s11); !active {
					g.counters.traceActivations.Add(1)
					g.traces.Start(s11, job)
				}
			}
		}
	}
	job, ok := g.traces.Get(s11)
	if !ok || s11 == 0 || !job.SGWTracesS11() {
		return
	}
	g.tracer.Message(job.Reference, "S11", "received", request)
	if response != nil {
		g.tracer.Message(job.Reference, "S11", "sent", *response)
	}
}

// traceS5 records a traced UE's S5 request from a PGW and this SGW's answer.
func (g *Gateway) traceS5(request gtpv2.Message, response *gtpv2.Message) {
	if g.tracer == nil || !request.Header.HasTEID {
		return
	}
	current, ok := g.store.FindByS5TEID(request.Header.TEID)
	if !ok {
		return
	}
	job, ok := g.traces.Get(current.S11Control.TEID)
	if !ok || !job.SGWTracesS5() {
		return
	}
	g.tracer.Message(job.Reference, "S5", "received", request)
	if response != nil {
		g.tracer.Message(job.Reference, "S5", "sent", *response)
	}
}

// endTrace ends the trace of a UE whose last PDN connection is gone.
func (g *Gateway) endTrace(s11 uint32) {
	if job, ok := g.traces.Stop(s11, nil); ok {
		g.tracer.End(job.Reference)
	}
}
