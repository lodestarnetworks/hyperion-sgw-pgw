package gateway

import (
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Subscriber trace on the PGW (TS 32.422 clause 4.2.2). The SGW forwards
// Trace Session Activation and Deactivation for a PDN connection when the
// trace covers the PDN GW, and Create Session Request carries Trace
// Information when the trace starts at attach. This PGW then records the PDN
// connection's S5 messages when the List of Interfaces selects S5. Records
// carry no subscriber identity (see internal/tracing).

// traceSession handles the one-way Trace Session Activation and Deactivation.
func (g *Gateway) traceSession(peer netip.AddrPort, request gtpv2.Message) {
	if g.tracer == nil {
		g.counters.rejected.Add(1)
		return
	}
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok || current.SGWControl.IP.Unmap() != peer.Addr().Unmap() {
		g.reject("trace", peer, "trace for an unknown PDN connection")
		return
	}
	if request.Header.MessageType == gtpv2.MessageTraceSessionActivation {
		ie, ok := request.Find(gtpv2.IETraceInformation, 0)
		job, err := ie.TraceInformation()
		if !ok || err != nil || !job.TracesPGW() {
			g.reject("trace", peer, "invalid Trace Information")
			return
		}
		g.counters.traceActivations.Add(1)
		g.traces.Start(current.ID, job)
		return
	}
	ie, ok := request.Find(gtpv2.IETraceReference, 0)
	reference, err := ie.TraceReference()
	if !ok || err != nil {
		g.reject("trace", peer, "invalid Trace Reference")
		return
	}
	g.counters.traceDeactivations.Add(1)
	if job, stopped := g.traces.Stop(current.ID, &reference); stopped {
		g.tracer.End(job.Reference)
	}
}

// traceS5 records a traced PDN connection's S5 request and this PGW's answer.
// An accepted Create Session Request with Trace Information starts the trace.
func (g *Gateway) traceS5(request gtpv2.Message, response *gtpv2.Message) {
	if g.tracer == nil {
		return
	}
	teid := request.Header.TEID
	if request.Header.MessageType == gtpv2.MessageCreateSessionRequest && response != nil {
		ie, traced := request.Find(gtpv2.IETraceInformation, 0)
		// Table 7.2.2-1: the PGW S5/S8 control plane F-TEID is instance 1.
		sender, senderOK := response.Find(gtpv2.IEFTEID, 1)
		fteid, fteidErr := sender.FTEID()
		if job, err := ie.TraceInformation(); traced && err == nil && job.TracesPGW() && senderOK && fteidErr == nil {
			if current, ok := g.store.FindByControlTEID(fteid.TEID); ok {
				if _, active := g.traces.Get(current.ID); !active {
					g.counters.traceActivations.Add(1)
					g.traces.Start(current.ID, job)
				}
				teid = fteid.TEID
			}
		}
	}
	if teid == 0 {
		return
	}
	current, ok := g.store.FindByControlTEID(teid)
	if !ok {
		return
	}
	job, ok := g.traces.Get(current.ID)
	if !ok || !job.PGWTracesS5() {
		return
	}
	g.tracer.Message(job.Reference, "S5", "received", request)
	if response != nil {
		g.tracer.Message(job.Reference, "S5", "sent", *response)
	}
}
