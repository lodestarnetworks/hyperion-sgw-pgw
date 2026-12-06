package gatewayui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type fleetStatus struct {
	Roles []roleStatus `json:"roles"`
}
type roleStatus struct {
	Role       string         `json:"role"`
	Endpoint   string         `json:"endpoint"`
	Reachable  bool           `json:"reachable"`
	Healthy    bool           `json:"healthy"`
	Status     string         `json:"status"`
	ObservedAt time.Time      `json:"observedAt"`
	Metrics    []statusMetric `json:"metrics"`
	Events     []string       `json:"events,omitempty"`
	Error      string         `json:"error,omitempty"`
}
type statusMetric struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

var statusHTTP = &http.Client{
	Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: time.Second}).DialContext,
		MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// endpoint resolves only the four management listeners from the operator's configuration.
func collectStatus(ctx context.Context, endpoint func(role string) (string, error)) fleetStatus {
	roles := [...]string{"sgw-c", "sgw-u", "pgw-c", "pgw-u"}
	result := fleetStatus{Roles: make([]roleStatus, len(roles))}
	var wait sync.WaitGroup
	for i, role := range roles {
		// The resolver can read configuration shared by all four roles.
		address, err := endpoint(role)
		base, valid := managementBase(address)
		result.Roles[i] = roleStatus{Role: role, ObservedAt: time.Now().UTC(), Status: "unknown", Metrics: []statusMetric{}}
		if err != nil || !valid {
			result.Roles[i].Error = "Management endpoint is unavailable in the configuration"
			continue
		}
		result.Roles[i].Endpoint = base
		wait.Go(func() { pollRole(ctx, &result.Roles[i]) })
	}
	wait.Wait()
	return result
}

func managementBase(address string) (string, bool) {
	address = strings.TrimPrefix(address, "http://")
	host, port, err := net.SplitHostPort(strings.TrimSuffix(address, "/"))
	number, errPort := strconv.ParseUint(port, 10, 16)
	if err != nil || errPort != nil || number == 0 {
		return "", false
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
		return "", false
	}
	return (&url.URL{Scheme: "http", Host: net.JoinHostPort(ip.String(), port)}).String(), true
}

func statusGet(ctx context.Context, base, path string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return nil, 0, err
	}
	res, err := statusHTTP.Do(req)
	if err != nil {
		return nil, 0, errors.New("management request failed")
	}
	defer res.Body.Close()
	const bodyLimit = 2 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, bodyLimit+1))
	if err != nil || len(body) > bodyLimit {
		return nil, res.StatusCode, errors.New("management response is incomplete or too large")
	}
	return body, res.StatusCode, nil
}

type gatewayHealth struct {
	Status                    string
	Healthy                   *bool
	Component, Mode, Datapath string
	Components                map[string]string
}

func parseHealth(role string, body []byte) (gatewayHealth, error) {
	var health gatewayHealth
	if err := json.Unmarshal(body, &health); err != nil || health.Status == "" {
		return health, errors.New("Invalid health response")
	}
	switch role {
	case "sgw-c", "sgw-u":
		mode := "live-lte"
		if role == "sgw-u" {
			mode = "live-sgwu"
		}
		if health.Components[role] == "" || health.Mode != mode {
			return health, errors.New("Endpoint did not identify the configured SGW role")
		}
	case "pgw-c", "pgw-u":
		if health.Component != role || health.Healthy == nil {
			return health, errors.New("Endpoint did not identify the configured PGW role")
		}
	default:
		return health, errConfigRole
	}
	return health, nil
}

// RoleResponding verifies the identity of the service on a saved management
// address. A gateway may identify itself before its PFCP peer is associated.
func RoleResponding(ctx context.Context, role, address string) bool {
	base, ok := managementBase(address)
	if !ok {
		return false
	}
	body, code, err := statusGet(ctx, base, "/healthz")
	if err != nil || (code != http.StatusOK && code != http.StatusServiceUnavailable) {
		return false
	}
	_, err = parseHealth(role, body)
	return err == nil
}

func pollRole(ctx context.Context, role *roleStatus) {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	body, code, err := statusGet(ctx, role.Endpoint, "/healthz")
	role.Reachable = code != 0
	if err != nil {
		role.Error = err.Error()
		return
	}
	if code != http.StatusOK && code != http.StatusServiceUnavailable {
		role.Error = fmt.Sprintf("Health returned HTTP %d", code)
		return
	}
	health, err := parseHealth(role.Role, body)
	if err != nil {
		role.Error = err.Error()
		return
	}
	isSGW := strings.HasPrefix(role.Role, "sgw-")
	if isSGW {
		role.Healthy = code == http.StatusOK && health.Status == "healthy" && health.Components[role.Role] == "healthy"
	} else {
		role.Healthy = code == http.StatusOK && *health.Healthy
	}
	role.Status = health.Status
	if health.Datapath != "" {
		role.Metrics = append(role.Metrics, statusMetric{"Datapath", health.Datapath})
	}
	path := "/metrics"
	if isSGW {
		path = "/api/v1/dashboard"
	}
	body, code, err = statusGet(ctx, role.Endpoint, path)
	if err != nil {
		role.Error = err.Error()
		return
	}
	if code != http.StatusOK {
		role.Error = fmt.Sprintf("Telemetry returned HTTP %d", code)
		return
	}
	if isSGW {
		readSGW(role, body)
	} else {
		readPGW(role, body, health.Datapath)
	}
}

var sgwFields = map[string][][2]string{
	"sgw-c": {
		{"activeSessions", "Active sessions"}, {"activeBearers", "Active bearers"}, {"activeTransactions", "Active transactions"},
		{"pfcpUsageUplinkBytes", "Reported uplink bytes"}, {"pfcpUsageDownlinkBytes", "Reported downlink bytes"},
		{"retransmissions", "Retransmissions"}, {"controlRequestDrops", "Dropped control requests"}, {"peerRestarts", "Peer restarts"},
	},
	"sgw-u": {
		{"pfcpSessions", "PFCP sessions"}, {"pdrs", "Packet detection rules"}, {"forwardedPackets", "Forwarded packets"},
		{"forwardedBytes", "Forwarded bytes"}, {"uplinkTxPackets", "Uplink TX packets"}, {"downlinkTxPackets", "Downlink TX packets"},
		{"uplinkTxBytes", "Uplink TX bytes"}, {"downlinkTxBytes", "Downlink TX bytes"}, {"droppedPackets", "Dropped packets"},
	},
}

func readSGW(role *roleStatus, data []byte) {
	var dash struct {
		SGWC, SGWU map[string]json.RawMessage
		Events     []struct {
			At                        time.Time
			Component, Kind, Severity string
		}
	}
	if err := json.Unmarshal(data, &dash); err != nil {
		role.Error = "Invalid SGW dashboard response"
		return
	}
	component := dash.SGWC
	if role.Role == "sgw-u" {
		component = dash.SGWU
	}
	for _, field := range sgwFields[role.Role] {
		val, err := strconv.ParseUint(string(component[field[0]]), 10, 64)
		if err == nil {
			role.Metrics = append(role.Metrics, statusMetric{field[1], strconv.FormatUint(val, 10)})
		}
	}
	if len(role.Metrics) == 0 {
		role.Error = "No supported counters in the SGW dashboard"
	}
	for _, field := range [][2]string{{"dataplaneMode", "Datapath"}, {"pfcpAssociationPhase", "PFCP association"}} {
		var value string
		if json.Unmarshal(component[field[0]], &value) == nil && value != "" {
			role.Metrics = append(role.Metrics, statusMetric{field[1], value})
		}
	}
	for _, ev := range dash.Events {
		if ev.Component != role.Role {
			continue
		}
		// Event context and free-form summaries can contain subscriber or peer identifiers.
		name := eventKinds[ev.Kind]
		if name == "" {
			name = "Gateway event"
		}
		if ev.Severity == "error" || ev.Severity == "warning" || ev.Severity == "info" {
			name += " (" + ev.Severity + ")"
		}
		if !ev.At.IsZero() {
			name = ev.At.UTC().Format("2006-01-02 15:04:05 UTC") + " · " + name
		}
		role.Events = append(role.Events, name)
		if len(role.Events) == 8 {
			break
		}
	}
}

var eventKinds = map[string]string{
	"startup": "Gateway startup", "pfcp-association": "PFCP association", "pfcp-reconciliation": "PFCP reconciliation",
	"create-session": "Create session", "delete-session": "Delete session", "modify-bearer": "Modify bearer",
	"create-bearer": "Create bearer", "update-bearer": "Update bearer", "delete-bearer": "Delete bearer",
	"release-access-bearers": "Release access bearers", "ddn": "Downlink data notification",
	"gtpu-path": "GTP-U path change", "path": "Peer path change", "recovery": "Peer recovery",
	"error-indication": "Error indication", "indirect-forwarding": "Indirect forwarding", "reconciliation": "Session reconciliation",
	"partial-failure": "Partial failure", "sgw-relocation": "SGW relocation", "suspend": "Suspend signalling",
	"user-plane-failover": "User plane failover", "delete-bearer-rollback": "Delete bearer rollback",
}

// A PGW exports active-session gauges per APN, while packet and byte counters
// are per node and direction. Sum only the exact label sets emitted for each
// metric so a new, differently scoped series cannot be counted twice.
type pgwField struct {
	label  string
	series *regexp.Regexp
}

func pgwSeries(label, name, labels string) pgwField {
	return pgwField{label, regexp.MustCompile("^" + name + `\{` + labels + `\}$`)}
}

var pgwFields = map[string][]pgwField{
	"pgw-c": {
		pgwSeries("Active sessions", "pfcp_sessions_active", `apn="[a-zA-Z0-9._-]+",node="pgw-c"`),
		pgwSeries("Dedicated bearers", "lodestar_pgw_dedicated_bearers_active", `apn="[a-zA-Z0-9._-]+",node="pgw-c"`),
		pgwSeries("Create sessions accepted", "lodestar_pgw_create_session_total", `node="pgw-c",result="accepted"`),
		pgwSeries("Create sessions rejected", "lodestar_pgw_create_session_total", `node="pgw-c",result="rejected"`),
		pgwSeries("Sessions deleted", "lodestar_pgw_delete_session_total", `node="pgw-c",result="accepted"`),
		pgwSeries("Reported uplink bytes", "lodestar_pgw_pfcp_usage_bytes_total", `direction="uplink",node="pgw-c"`),
		pgwSeries("Reported downlink bytes", "lodestar_pgw_pfcp_usage_bytes_total", `direction="downlink",node="pgw-c"`),
	},
	"pgw-u": {
		pgwSeries("Sessions in APN pools", "pfcp_sessions_active", `apn="[a-zA-Z0-9._-]+",node="pgw-u"`),
		pgwSeries("Unmatched sessions", "lodestar_pgwu_sessions_unmatched_pool", `node="pgw-u"`),
		pgwSeries("Forwarded packets", "lodestar_pgwu_forwarded_packets_total", `node="pgw-u"`),
		pgwSeries("Uplink TX packets", "lodestar_pgwu_packets_total", `direction="uplink",node="pgw-u",stage="tx"`),
		pgwSeries("Downlink TX packets", "lodestar_pgwu_packets_total", `direction="downlink",node="pgw-u",stage="tx"`),
		pgwSeries("Uplink bytes", "lodestar_pgwu_uplink_bytes_total", `node="pgw-u"`),
		pgwSeries("Downlink bytes", "lodestar_pgwu_downlink_bytes_total", `node="pgw-u"`),
		pgwSeries("Unknown TEID drops", "lodestar_pgwu_dropped_packets_total", `node="pgw-u",reason="unknown_teid"`),
	},
}

func readPGW(role *roleStatus, body []byte, datapath string) {
	fields := pgwFields[role.Role]
	totals := make([]float64, len(fields))
	found := make([]bool, len(fields))
	for line := range strings.SplitSeq(string(body), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		series, raw, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		for i, field := range fields {
			if !field.series.MatchString(series) {
				continue
			}
			value, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
			if err == nil && value >= 0 && !math.IsInf(value, 0) && !math.IsNaN(value) {
				totals[i] += value
				found[i] = true
			}
			break
		}
	}
	base := len(role.Metrics)
	for i, field := range fields {
		// The kernel PGW-U supplies aggregate link counters, but does not
		// implement the portable stage-specific TX or unknown-TEID counters.
		if strings.HasPrefix(datapath, "kernel-gtp/") && (strings.Contains(field.label, " TX ") || field.label == "Unknown TEID drops") {
			continue
		}
		if found[i] {
			role.Metrics = append(role.Metrics, statusMetric{field.label, strconv.FormatFloat(totals[i], 'f', -1, 64)})
		}
	}
	if len(role.Metrics) == base {
		role.Error = "No supported counters in the PGW metrics response"
	}
}
