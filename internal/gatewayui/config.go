// The console edits an explicit set of scalar and list fields. All other
// configuration, including credentials, remains in the local YAML document.
package gatewayui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

var (
	errConfigRole     = errors.New("unknown gateway role")
	errConfigConflict = errors.New("the configuration changed or another operation is in progress; reload and try again")
	errConfigInput    = errors.New("invalid configuration")
)

type configStore struct{ dir string }

type configField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Value       any    `json:"value"`
}

type configView struct {
	Role     string        `json:"role"`
	Revision string        `json:"revision"`
	Fields   []configField `json:"fields"`
}

var roleFields = map[string][]string{
	"sgw-c": {"management_listen", "sgwu_metrics_url", "s11_listen", "s11_advertise", "allowed_mme", "s5_listen", "s5_advertise", "pgw_control", "pfcp_listen", "pfcp_advertise", "pfcp_remote", "sgwu_access_ip", "sgwu_core_ip"},
	"sgw-u": {"management_listen", "access_gtpu_listen", "allowed_access_peers", "core_gtpu_listen", "allowed_core_peers", "pfcp_listen", "pfcp_advertise", "allowed_sgwc"},
	"pgw-c": {"management_listen", "apn", "ue_pool_prefix", "ue_gateway", "dns_ipv4", "ipv4_link_mtu", "apn_ambr_uplink_bps", "apn_ambr_downlink_bps", "s5_listen", "s5_advertise", "allowed_sgw", "pfcp_listen", "pfcp_advertise", "pfcp_remote", "pgwu_user_ip"},
	"pgw-u": {"management_listen", "apn", "ue_pool_prefix", "ue_gateway", "s5_gtpu_listen", "allowed_sgwu", "pfcp_listen", "pfcp_advertise", "allowed_pgwc", "tunnel_name"},
}

type fieldSpec struct{ label, help, kind string }

var gatewayFields = map[string]fieldSpec{
	"sgwu_metrics_url":      {"SGW-U monitoring URL", "HTTP or HTTPS base URL of the SGW-U management listener.", "text"},
	"management_listen":     {"Management listener", "Local IPv4 address and TCP port for the status API.", "text"},
	"s11_listen":            {"S11 listener", "Local address and UDP port for signalling with the MME.", "text"},
	"s11_advertise":         {"Advertised S11 address", "Address the MME uses to reach this SGW-C.", "text"},
	"allowed_mme":           {"Allowed MMEs", "S11 source addresses of the MMEs this gateway accepts.", "list"},
	"s5_listen":             {"S5 control listener", "Local address and UDP port for signalling between the SGW-C and PGW-C.", "text"},
	"s5_advertise":          {"Advertised S5 control address", "Address the other gateway uses for S5 signalling.", "text"},
	"pgw_control":           {"Default PGW-C", "S5 control address and UDP port of the default PGW-C.", "text"},
	"pfcp_listen":           {"PFCP listener", "Local address and UDP port for the control and user plane association.", "text"},
	"pfcp_advertise":        {"Advertised PFCP address", "Local PFCP address presented to the peer gateway.", "text"},
	"pfcp_remote":           {"PFCP user plane", "Address and UDP port of the matching user-plane gateway.", "text"},
	"sgwu_access_ip":        {"SGW-U radio address", "S1-U address given to the eNodeB.", "text"},
	"sgwu_core_ip":          {"SGW-U core address", "S5-U address used between SGW-U and PGW-U.", "text"},
	"access_gtpu_listen":    {"Radio traffic listener", "Local S1-U address and UDP port.", "text"},
	"allowed_access_peers":  {"Allowed radio peers", "Source addresses of the eNodeBs sending GTP-U traffic, or networks such as 10.77.0.0/24.", "list"},
	"core_gtpu_listen":      {"Core traffic listener", "Local S5-U address and UDP port for PGW traffic.", "text"},
	"allowed_core_peers":    {"Allowed core peers", "GTP-U source addresses of the PGW user planes.", "list"},
	"allowed_sgwc":          {"Allowed SGW controllers", "PFCP source addresses of the SGW controllers.", "list"},
	"apn":                   {"APN", "Packet network name configured in the subscriber profile and on the UE.", "text"},
	"ue_pool_prefix":        {"Subscriber IPv4 pool", "IPv4 subnet in CIDR notation from which phones receive addresses.", "text"},
	"ue_gateway":            {"Subscriber gateway", "Gateway IPv4 address inside the subscriber pool.", "text"},
	"dns_ipv4":              {"Subscriber DNS servers", "Two reachable IPv4 resolvers offered to phones.", "list"},
	"ipv4_link_mtu":         {"IPv4 link MTU", "Maximum IPv4 packet size advertised to the UE, in bytes.", "number"},
	"apn_ambr_uplink_bps":   {"APN uplink bit rate", "Aggregate uplink limit in bits per second.", "number"},
	"apn_ambr_downlink_bps": {"APN downlink bit rate", "Aggregate downlink limit in bits per second.", "number"},
	"allowed_sgw":           {"Allowed serving gateways", "S5 control addresses accepted from serving gateways.", "list"},
	"pgwu_user_ip":          {"PGW-U traffic address", "S5-U address advertised for the PGW user plane.", "text"},
	"s5_gtpu_listen":        {"S5 user traffic listener", "Local S5-U address and UDP port for SGW traffic.", "text"},
	"allowed_sgwu":          {"Allowed SGW user planes", "SGW-U addresses allowed to send GTP-U traffic.", "list"},
	"allowed_pgwc":          {"Allowed PGW controllers", "PFCP source addresses of the PGW controllers.", "list"},
	"tunnel_name":           {"Packet network interface", "Name of the tunnel that the PGW-U creates for subscriber traffic. Do not enter a network card.", "text"},
}

func newConfigStore(dir string) (*configStore, error) {
	if dir == "" {
		return nil, errors.New("a configuration directory is required")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, errors.New("cannot open the configuration directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("the configuration path must be a directory")
	}
	return &configStore{dir: dir}, nil
}

func (s *configStore) path(role string) (string, error) {
	if _, ok := roleFields[role]; !ok {
		return "", errConfigRole
	}
	return filepath.Join(s.dir, role+".yaml"), nil
}

type configDocument struct {
	raw      []byte
	info     os.FileInfo
	root     yaml.Node
	nodes    map[string]*yaml.Node
	revision string
}

func readRoleFile(path string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errors.New("cannot open the selected role configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, errors.New("the role configuration must be a regular file")
	}
	const maxSize = 1 << 20 // Matches the four loaders.
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, nil, errors.New("cannot read the role configuration within the one MiB limit")
	}
	return data, info, nil
}

func readDocument(path string) (*configDocument, error) {
	raw, info, err := readRoleFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	d := &configDocument{raw: raw, info: info, revision: hex.EncodeToString(sum[:]), nodes: make(map[string]*yaml.Node)}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&d.root) != nil || len(d.root.Content) != 1 || d.root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: expected a YAML mapping", errConfigInput)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: expected one YAML document", errConfigInput)
	}
	entries := d.root.Content[0].Content
	for i := 0; i < len(entries); i += 2 {
		k := entries[i]
		if k.Kind != yaml.ScalarNode || d.nodes[k.Value] != nil {
			return nil, fmt.Errorf("%w: invalid or duplicate YAML key", errConfigInput)
		}
		d.nodes[k.Value] = entries[i+1]
	}
	return d, nil
}

// Linked nodes can reference credentials or change fields outside the form.
// Present only directly editable values of the expected YAML type.
func fieldValue(node *yaml.Node, kind string) (any, bool) {
	if node == nil || node.Anchor != "" {
		return nil, false
	}
	switch kind {
	case "text":
		if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str" {
			return node.Value, true
		}
	case "number":
		var v int64
		if node.Kind == yaml.ScalarNode && node.ShortTag() == "!!int" && node.Decode(&v) == nil && v >= 0 && v <= 1<<53-1 {
			return v, true
		}
	case "list":
		if node.Kind != yaml.SequenceNode || node.ShortTag() != "!!seq" {
			return nil, false
		}
		v := make([]string, len(node.Content))
		for i, n := range node.Content {
			if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" || n.Anchor != "" {
				return nil, false
			}
			v[i] = n.Value
		}
		return v, true
	}
	return nil, false
}

// The SGW-C metrics field can also be configured manually with credentials.
// Publish only a literal, credential-free base URL in the 10/8 profile.
func metricsBaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !netip.MustParsePrefix("10.0.0.0/8").Contains(addr) {
		return false
	}
	if u.Host == addr.String() {
		return true
	}
	peer, err := netip.ParseAddrPort(u.Host)
	return err == nil && peer.Port() > 0 && peer.Addr() == addr
}

func (d *configDocument) view(role string) configView {
	out := configView{Role: role, Revision: d.revision, Fields: []configField{}}
	for _, key := range roleFields[role] {
		spec := gatewayFields[key]
		if value, ok := fieldValue(d.nodes[key], spec.kind); ok {
			if key == "sgwu_metrics_url" && !metricsBaseURL(value.(string)) {
				continue
			}
			out.Fields = append(out.Fields, configField{key, spec.label, spec.help, spec.kind, value})
		}
	}
	return out
}

func (s *configStore) get(role string) (configView, error) {
	path, err := s.path(role)
	if err != nil {
		return configView{}, err
	}
	d, err := readDocument(path)
	if err != nil {
		return configView{}, err
	}
	return d.view(role), nil
}

func (s *configStore) managementEndpoint(role string) (string, error) {
	path, err := s.path(role)
	if err != nil {
		return "", err
	}
	d, err := readDocument(path)
	if err != nil {
		return "", err
	}
	v, ok := fieldValue(d.nodes["management_listen"], "text")
	if ok {
		ap, err := netip.ParseAddrPort(v.(string))
		// The gateway's management profile uses IPv4 in 10/8. Only literal
		// configured endpoints are eligible for HTTP monitoring.
		if err == nil && ap.Port() != 0 && netip.MustParsePrefix("10.0.0.0/8").Contains(ap.Addr()) {
			return "http://" + ap.String(), nil
		}
	}
	return "", fmt.Errorf("%w: invalid management listener", errConfigInput)
}

func checkRole(role, path string) error {
	var err error
	switch role {
	case "sgw-c":
		_, err = config.LoadSGWC(path)
	case "sgw-u":
		_, err = config.LoadSGWU(path)
	case "pgw-c":
		_, err = config.LoadPGWC(path)
	case "pgw-u":
		_, err = config.LoadPGWU(path)
	default:
		return errConfigRole
	}
	if err != nil {
		// Native errors can quote uneditable YAML or private file locations. One
		// field's name can be part of another word, such as apn in apn_profiles.
		field := ""
		for _, key := range roleFields[role] {
			if len(key) > len(field) && strings.Contains(err.Error(), key) {
				field = key
			}
		}
		if field != "" {
			return fmt.Errorf("%w: %s rejected %s. Check the value and its matching peer or pool", errConfigInput, role, gatewayFields[field].label)
		}
		return fmt.Errorf("%w: %s rejected the configuration; check the role fields and run --check-config locally for details", errConfigInput, role)
	}
	return nil
}

func normalizeValue(kind string, v any) (any, bool) {
	switch kind {
	case "text":
		str, ok := v.(string)
		return str, ok
	case "list":
		switch list := v.(type) {
		case []string:
			return list, true
		case []any:
			items := make([]string, len(list))
			for i, val := range list {
				s, ok := val.(string)
				if !ok {
					return nil, false
				}
				items[i] = s
			}
			return items, true
		}
	case "number":
		var n int64
		switch x := v.(type) {
		case int:
			n = int64(x)
		case int64:
			n = x
		case json.Number:
			var err error
			n, err = x.Int64()
			if err != nil {
				return nil, false
			}
		case float64:
			if math.IsNaN(x) || x < 0 || x > 1<<53-1 || math.Trunc(x) != x {
				return nil, false
			}
			n = int64(x)
		default:
			return nil, false
		}
		return n, n >= 0 && n <= 1<<53-1
	}
	return nil, false
}

func setField(node *yaml.Node, value any) {
	switch v := value.(type) {
	case string:
		node.Value = v
	case int64:
		node.Value = strconv.FormatInt(v, 10)
	case []string:
		for i, item := range v {
			if i < len(node.Content) {
				node.Content[i].Value = item
			} else {
				node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item})
			}
		}
		for _, old := range node.Content[len(v):] {
			for _, comment := range []string{old.HeadComment, old.LineComment, old.FootComment} {
				if comment != "" {
					node.FootComment = strings.TrimSpace(node.FootComment + "\n" + comment)
				}
			}
		}
		node.Content = node.Content[:len(v)]
	}
}

func (d *configDocument) patch(role string, changes map[string]any) (bool, error) {
	editable := make(map[string]configField)
	for _, field := range d.view(role).Fields {
		editable[field.Key] = field
	}
	changed := false
	for key, raw := range changes {
		field, ok := editable[key]
		if !ok {
			return false, fmt.Errorf("%w: an unsupported field was supplied", errConfigInput)
		}
		value, ok := normalizeValue(field.Type, raw)
		if !ok {
			return false, fmt.Errorf("%w: invalid value type for %s", errConfigInput, field.Key)
		}
		if key == "sgwu_metrics_url" && !metricsBaseURL(value.(string)) {
			return false, fmt.Errorf("%w: enter a plain HTTP(S) base URL for the SGW-U monitoring listener in 10.0.0.0/8", errConfigInput)
		}
		if !reflect.DeepEqual(field.Value, value) {
			setField(d.nodes[key], value)
			changed = true
		}
	}
	return changed, nil
}

// Lock the directory inode, which survives atomic replacement of role files.
// Independent console instances take the same lock. Ordinary reads need no lock.
func (s *configStore) lockDirectory() (*os.File, error) {
	dir, err := os.Open(s.dir)
	if err != nil {
		return nil, errors.New("cannot access the configuration directory")
	}
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errConfigConflict
		}
		return nil, errors.New("cannot lock the configuration directory")
	}
	return dir, nil
}

func checkRevision(path, rev string) error {
	raw, _, err := readRoleFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if rev == "" || hex.EncodeToString(sum[:]) != rev {
		return errConfigConflict
	}
	return nil
}

func (s *configStore) withRevision(role, revision string, apply func() error) error {
	path, err := s.path(role)
	if err != nil {
		return err
	}
	dir, err := s.lockDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := checkRevision(path, revision); err != nil {
		return err
	}
	if err := checkRole(role, path); err != nil {
		return err
	}
	if err := checkRevision(path, revision); err != nil {
		return err
	}
	return apply()
}

func writePrivateTemp(dir, pattern string, raw []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", errors.New("cannot create a private file in the configuration directory")
	}
	name := f.Name()
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		os.Remove(name)
		return "", errors.New("cannot write the temporary configuration")
	}
	return name, nil
}

func preserveMetadata(name string, info os.FileInfo, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st := info.Sys().(*syscall.Stat_t)
	if err = f.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return errors.New("cannot preserve the configuration owner and group")
	}
	if err = f.Chmod(mode); err != nil {
		return errors.New("cannot preserve the configuration mode")
	}
	return f.Sync()
}

func (s *configStore) update(role, revision string, changes map[string]any, save bool) (configView, error) {
	path, err := s.path(role)
	if err != nil {
		return configView{}, err
	}
	dir, err := s.lockDirectory()
	if err != nil {
		return configView{}, err
	}
	defer dir.Close()
	d, err := readDocument(path)
	if err != nil {
		return configView{}, err
	}
	if revision == "" || revision != d.revision {
		return configView{}, errConfigConflict
	}
	changed, err := d.patch(role, changes)
	if err != nil {
		return configView{}, err
	}
	if !changed {
		if err := checkRole(role, path); err != nil {
			return configView{}, err
		}
		return d.view(role), nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if enc.Encode(&d.root) != nil || enc.Close() != nil {
		return configView{}, errors.New("cannot encode the role configuration")
	}
	if buf.Len() > 1<<20 {
		return configView{}, fmt.Errorf("%w: file exceeds one MiB", errConfigInput)
	}
	staged, err := writePrivateTemp(s.dir, ".gateway-ui-*.yaml", buf.Bytes())
	if err != nil {
		return configView{}, err
	}
	defer os.Remove(staged)
	if err := checkRole(role, staged); err != nil {
		return configView{}, err
	}
	if err := checkRevision(path, revision); err != nil {
		return configView{}, err
	}
	if !save {
		return d.view(role), nil
	}

	backup, err := writePrivateTemp(s.dir, ".gateway-backup-*", d.raw)
	if err != nil {
		return configView{}, err
	}
	defer os.Remove(backup)
	if err := preserveMetadata(staged, d.info, d.info.Mode()); err != nil {
		return configView{}, err
	}
	if err := preserveMetadata(backup, d.info, 0600); err != nil {
		return configView{}, err
	}
	if err := os.Rename(backup, path+".bak"); err != nil {
		return configView{}, errors.New("cannot publish the previous configuration backup")
	}
	if err := dir.Sync(); err != nil {
		return configView{}, errors.New("cannot sync the configuration backup")
	}
	if err := checkRevision(path, revision); err != nil {
		return configView{}, err
	}
	if err := os.Rename(staged, path); err != nil {
		return configView{}, errors.New("cannot replace the role configuration")
	}
	if err := dir.Sync(); err != nil {
		return configView{}, errors.New("configuration replaced; directory sync failed. Reload and check the saved revision")
	}
	sum := sha256.Sum256(buf.Bytes())
	d.revision = hex.EncodeToString(sum[:])
	return d.view(role), nil
}
