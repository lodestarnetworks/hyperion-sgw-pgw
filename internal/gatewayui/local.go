package gatewayui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RoleStatus is what the console shows for one role.
type RoleStatus = roleStatus

// Status polls the four roles at the management listeners in their files in
// dir, for command-line tools on the gateway host.
func Status(ctx context.Context, dir string) ([]RoleStatus, error) {
	store, err := newConfigStore(dir)
	if err != nil {
		return nil, err
	}
	return collectStatus(ctx, store.managementEndpoint).Roles, nil
}

// ActiveSessions returns the role's session count, if it reports one. Controllers
// and user planes call it by different names.
func (r roleStatus) ActiveSessions() (int, bool) {
	for _, metric := range r.Metrics {
		if slices.Contains([]string{"Active sessions", "PFCP sessions", "Sessions in APN pools"}, metric.Label) {
			count, err := strconv.Atoi(metric.Value)
			return count, err == nil
		}
	}
	return 0, false
}

// AddToList adds values to a list field of one role file, with the checks, lock
// and backup of a save in the console. It reports whether the file changed.
func AddToList(dir, role, field string, values ...string) (bool, error) {
	store, err := newConfigStore(dir)
	if err != nil {
		return false, err
	}
	view, err := store.get(role)
	if err != nil {
		return false, err
	}
	for _, current := range view.Fields {
		list, ok := current.Value.([]string)
		if current.Key != field || !ok {
			continue
		}
		merged := slices.Clone(list)
		for _, value := range values {
			if !slices.Contains(merged, value) {
				merged = append(merged, value)
			}
		}
		if len(merged) == len(list) {
			return false, nil
		}
		_, err := store.update(role, view.Revision, map[string]any{field: merged}, true)
		return err == nil, err
	}
	return false, fmt.Errorf("%w: %s.yaml has no plain list %s", errConfigInput, role, field)
}

// RefusedMME is an MME whose requests the gateway ignores.
type RefusedMME struct {
	Address netip.Addr
	Last    time.Time
}

// Refusals reports who the gateway turned away since it started: the MMEs that
// are not in allowed_mme, and the number of radio packets from senders that are
// not in allowed_access_peers.
func Refusals(ctx context.Context, dir string) (mmes []RefusedMME, radioPackets uint64) {
	store, err := newConfigStore(dir)
	if err != nil {
		return nil, 0
	}
	return collectRefusals(ctx, store.managementEndpoint)
}

func collectRefusals(ctx context.Context, endpoint func(role string) (string, error)) (mmes []RefusedMME, radioPackets uint64) {
	get := func(role, path string, into any) {
		if base, err := endpoint(role); err == nil {
			if body, code, err := statusGet(ctx, base, path); err == nil && code == http.StatusOK {
				_ = json.Unmarshal(body, into)
			}
		}
	}
	var log struct {
		Events []struct {
			At            time.Time
			Kind, Summary string
			Context       map[string]string
		}
	}
	get("sgw-c", "/api/v1/events?limit=200", &log)
	for _, event := range log.Events {
		peer, err := netip.ParseAddrPort(event.Context["peer"])
		if err != nil || event.Kind != "s11" || !strings.Contains(event.Summary, "non-allowlisted MME") {
			continue
		}
		i := slices.IndexFunc(mmes, func(m RefusedMME) bool { return m.Address == peer.Addr() })
		if i < 0 {
			mmes = append(mmes, RefusedMME{peer.Addr(), event.At})
		} else if event.At.After(mmes[i].Last) {
			mmes[i].Last = event.At
		}
	}
	var dashboard struct {
		SGWU struct{ UnauthorizedPeers uint64 }
	}
	get("sgw-u", "/api/v1/dashboard", &dashboard)
	return mmes, dashboard.SGWU.UnauthorizedPeers
}
