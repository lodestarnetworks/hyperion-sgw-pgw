package main

import (
	"encoding/json"
	"net/http"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// Only the dedicated loopback listener serves this view. It is populated
// directly from the reconciled, journal-backed store, including idle PDNs.
func drainInventoryHandler(store *session.Store, listen netip.AddrPort, advertised, mme netip.Addr) http.Handler {
	// The inventory is consumed by a peer that targets the published F-TEID.
	sgw := netip.AddrPortFrom(advertised, listen.Port())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /s11-drain/v1/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		rows, err := store.DrainInventory(sgw.Addr(), mme)
		if err != nil {
			http.Error(w, "S11 inventory ownership or journal failure", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Schema   string             `json:"schema"`
			SGW      netip.AddrPort     `json:"sgw"`
			MME      netip.Addr         `json:"mme"`
			Total    int                `json:"total"`
			Sessions []session.DrainRow `json:"sessions"`
		}{"lodestar.sgw.s11-inventory.v1", sgw, mme, len(rows), rows})
	})
	return mux
}
