package policyapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// maxFailedPCSCFs bounds the P-CSCF addresses one restoration may exclude.
const maxFailedPCSCFs = 16

// pcscfRestorationRequest is the optional body of a P-CSCF restoration: the
// P-CSCF addresses that failed, to leave out of the UE's new list.
type pcscfRestorationRequest struct {
	Failed []string `json:"failed"`
}

// restorePCSCF hands the UE of one PDN connection a new P-CSCF list (TS
// 23.380 clause 5.4): POST /v1/sessions/{sessionID}/pcscf-restoration, with
// an optional body such as {"failed": ["192.0.2.10"]}. A UE that announced
// P-CSCF re-selection support gets the list in an Update Bearer Request; any
// other UE's PDN connection is released with "reactivation requested".
func (h *Handler) restorePCSCF(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := h.requestSessionID(writer, request)
	if !ok {
		return
	}
	var body pcscfRestorationRequest
	if err := decodeStrict(writer, request, h.maxBodyBytes, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	if len(body.Failed) > maxFailedPCSCFs {
		writeError(writer, http.StatusBadRequest, "invalid_body", "too many failed P-CSCF addresses")
		return
	}
	failed := make([]netip.Addr, 0, len(body.Failed))
	for _, raw := range body.Failed {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			writeError(writer, http.StatusBadRequest, "invalid_body", "failed P-CSCF addresses must be IP addresses")
			return
		}
		failed = append(failed, addr.Unmap())
	}
	if !h.acquire(writer) {
		return
	}
	defer h.release()
	defer h.locks.Lock(sessionID)()
	if _, found := findSession(h.gateway.Sessions(), sessionID); !found {
		writeError(writer, http.StatusNotFound, "session_not_found", "PGW-C session does not exist")
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), h.requestTimeout)
	defer cancel()
	outcome := h.gateway.RestorePCSCF(ctx, sessionID, failed)
	h.emit(Event{Operation: "pcscf-restoration", SessionID: sessionID, Result: string(outcome)})
	switch outcome {
	case gateway.PCSCFUpdated, gateway.PCSCFReleased:
		writeJSON(writer, http.StatusOK, map[string]string{"outcome": string(outcome)})
	case gateway.PCSCFGone:
		writeError(writer, http.StatusNotFound, "session_not_found", "PGW-C session does not exist or is not active")
	case gateway.PCSCFDisabled:
		writeError(writer, http.StatusConflict, "pcscf_restoration_disabled", "pcscf_restoration is not enabled on this PGW-C")
	case gateway.PCSCFNotApplicable:
		writeError(writer, http.StatusConflict, "pcscf_not_configured", "the session's APN has no P-CSCF")
	case gateway.PCSCFBusy:
		writer.Header().Set("Retry-After", "2")
		writeError(writer, http.StatusServiceUnavailable, "session_busy", "another procedure owns the PDN connection")
	default:
		writeError(writer, http.StatusBadGateway, "sgw_not_confirmed", "the SGW did not confirm the P-CSCF restoration")
	}
}
