package gx

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// TS 29.212 section 5.6.1 uses Diameter base protocol (RFC 6733 section 5.5).
// One watchdog belongs to one capability-checked TCP association. Publish the
// outstanding identifiers before writing, so an immediate DWA can settle it
// while WriteTo is still running.
type peerWatchdog struct {
	cfg         config.GxPeer
	interval    func() time.Duration
	mu          sync.Mutex
	conn        diam.Conn
	deadline    time.Time
	outstanding *diam.Message
	admit       func(diam.Conn) // non-nil while a previously failed peer proves its new connection
	answers     int
	observe     func(*diam.Message) // optional; sees each message from the configured PCRF
}

func watchdogInterval() time.Duration {
	return 8*time.Second + rand.N(4*time.Second)
}

func (w *peerWatchdog) received(next diam.HandlerFunc) diam.HandlerFunc {
	return func(conn diam.Conn, m *diam.Message) {
		w.mu.Lock()
		provisional := w.admit != nil
		w.mu.Unlock()
		if !provisional {
			w.activity(conn, m)
			next(conn, m)
		}
	}
}

func (w *peerWatchdog) activity(conn diam.Conn, m *diam.Message) {
	if !sameIdentity(m.AVP, avp.OriginHost, w.cfg.PeerHost) || !sameIdentity(m.AVP, avp.OriginRealm, w.cfg.PeerRealm) {
		return
	}
	if w.observe != nil {
		w.observe(m)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.conn != conn {
		return
	}
	if m.Header.CommandCode == diam.DeviceWatchdog && m.Header.CommandFlags&diam.RequestFlag == 0 {
		request := w.outstanding
		if request == nil || m.Header.CommandFlags&diam.ErrorFlag != 0 || m.Header.ApplicationID != 0 ||
			request.Header.HopByHopID != m.Header.HopByHopID || request.Header.EndToEndID != m.Header.EndToEndID ||
			uintValue(m.AVP, avp.ResultCode, 0) != diam.Success {
			return
		}
		w.outstanding = nil
		if w.admit != nil {
			w.answers++
			if w.answers == 3 {
				w.admit(conn)
				w.admit = nil
			}
			// During REOPEN, probes stay spaced from their send time. Only
			// a correlated DWA advances the RFC 3539 Appendix A counter.
			return
		}
	}
	if w.admit != nil {
		return
	}
	w.deadline = time.Now().Add(w.interval())
}

func (w *peerWatchdog) run(ctx context.Context, conn diam.Conn) {
	w.mu.Lock()
	w.conn = conn
	w.deadline = time.Now().Add(w.interval())
	if w.admit != nil {
		w.deadline = time.Now() // RFC 3539 §3.4.1 [5]: first probe on reopen is immediate
	}
	timer := time.NewTimer(time.Until(w.deadline))
	w.mu.Unlock()
	defer timer.Stop()
	defer func() {
		w.mu.Lock()
		w.conn = nil
		w.mu.Unlock()
	}()
	closed := conn.(diam.CloseNotifier).CloseNotify()
	for {
		select {
		case <-ctx.Done():
			return
		case <-closed:
			return
		case <-timer.C:
		}
		w.mu.Lock()
		if delay := time.Until(w.deadline); delay > 0 {
			w.mu.Unlock()
			timer.Reset(delay)
			continue
		}
		if w.outstanding != nil {
			if w.admit != nil && w.answers >= 0 {
				w.answers = -1
				w.deadline = time.Now().Add(w.interval())
				timer.Reset(time.Until(w.deadline))
				w.mu.Unlock()
				continue
			}
			w.mu.Unlock()
			conn.Close()
			return
		}
		request := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
		addOrigin(request, w.cfg)
		w.outstanding = request
		w.deadline = time.Now().Add(w.interval())
		w.mu.Unlock()

		// TCP supplies retransmission. Another DWR is only sent after the
		// outstanding one was answered (RFC 3539 section 3.4.1).
		if _, err := request.WriteTo(conn); err != nil {
			conn.Close()
			return
		}
		w.mu.Lock()
		timer.Reset(time.Until(w.deadline))
		w.mu.Unlock()
	}
}
