package main

import (
	"context"
	"errors"
	"os"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/s6b"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// Opening happens after PDN WAL replay, before either the single- or
// multiple-worker gateway starts accepting GTP requests.
func (r *runtimeConfig) openS6b(c config.PGWC, identity []byte, active []session.Session) error {
	if c.S6b != nil {
		p, err := s6b.Open(*c.S6b, c.StateFile+".s6b", c.StateWALMaxBytes, c.MaxSessions, identity, active)
		if err == nil {
			r.s6bPeer = p
		}
		return err
	}
	for _, s := range active {
		if s.AAASessionID != "" {
			return errors.New("S6b must be configured to restore registered PDNs")
		}
	}
	if c.StateFile != "" {
		if _, err := os.Lstat(c.StateFile + ".s6b"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("restore S6b configuration or archive its verified drained private ledger before disabling S6b")
		}
	}
	return nil
}
func (r runtimeConfig) accessPeer() gateway.AccessAuthorizer {
	if r.s6bPeer == nil {
		return nil
	}
	return r.s6bPeer
}
func (r runtimeConfig) startS6b(parent context.Context, g *gateway.Gateway) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() { defer close(done); r.s6bPeer.Run(ctx, g) }()
	return func() { cancel(); <-done }
}
func (r runtimeConfig) withS6bHealth(s pgwapi.Snapshot, apn string) pgwapi.Snapshot {
	if r.s6bPeer == nil {
		return s
	}
	ready := r.s6bPeer.Ready()
	s.Restoration.S6bReady = &ready
	val := float64(1)
	if !ready {
		val = 0
		s.Status += ", S6b AAA unavailable"
		if len(r.value.AllowedEPDG)+len(r.value.AllowedTWAN) > 0 {
			s.Healthy = false
		}
	}
	total := r.s6bPeer.Bindings()
	s.Restoration.S6bBindings = uint64(total)
	labels := map[string]string{"node": "pgw-c", "apn": apn}
	s.Metrics = append(s.Metrics, pgwapi.Metric{Name: "lodestar_pgw_s6b_peer_ready", Help: "Capability-checked AAA association with writable binding state.", Type: "gauge", Value: val, Labels: labels}, pgwapi.Metric{Name: "lodestar_pgw_s6b_bindings", Help: "S6b bindings retained through the final termination acknowledgement.", Type: "gauge", Value: float64(total), Labels: labels})
	return s
}
