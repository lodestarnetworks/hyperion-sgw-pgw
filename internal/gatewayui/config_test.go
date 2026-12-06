package gatewayui

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func testConfigStore(t *testing.T) *configStore {
	t.Helper()
	dir := t.TempDir()
	for role := range roleFields {
		data, err := os.ReadFile(filepath.Join("..", "..", "configs", "single-host", role+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, role+".yaml"), data, 0640); err != nil {
			t.Fatal(err)
		}
	}
	s, err := newConfigStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readTestRole(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestGatewayConfigStagesAndRecovers(t *testing.T) {
	s := testConfigStore(t)
	path, _ := s.path("pgw-c")
	original := bytes.ReplaceAll(readTestRole(t, path), []byte("apn: internet"), []byte("apn: internet # name from test profile"))
	original = append(original, []byte("\n# Additional settings maintained by file\nheartbeat_interval: 5s\n")...)
	if err := os.WriteFile(path, original, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	beforeInfo, _ := os.Stat(path)
	v, err := s.get("pgw-c")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(v)
	for _, hidden := range []string{"subscriber_salt", "public-example-salt", "heartbeat_interval"} {
		if bytes.Contains(encoded, []byte(hidden)) {
			t.Fatalf("form contains private field or value %q", hidden)
		}
	}
	changes := map[string]any{"apn": "labdata", "dns_ipv4": []any{"10.77.0.70", "10.77.0.71"}, "ipv4_link_mtu": json.Number("1380")}
	valid, err := s.update("pgw-c", v.Revision, changes, false)
	if err != nil || valid.Revision != v.Revision {
		t.Fatalf("validate: %v", err)
	}
	if _, err := os.Lstat(path + ".bak"); !os.IsNotExist(err) || !bytes.Equal(original, readTestRole(t, path)) {
		t.Fatal("validation modified on-disk state")
	}
	saved, err := s.update("pgw-c", v.Revision, changes, true)
	if err != nil || saved.Revision == v.Revision {
		t.Fatalf("save: %v", err)
	}
	read, err := s.get("pgw-c")
	if err != nil || !reflect.DeepEqual(saved, read) {
		t.Fatalf("saved view did not round-trip: %v", err)
	}
	current := readTestRole(t, path)
	for _, want := range []string{"apn: labdata # name from test profile", "1380", "10.77.0.71", "# Additional settings maintained by file", "heartbeat_interval: 5s", "subscriber_salt: public-example-salt-for-lab-only"} {
		if !bytes.Contains(current, []byte(want)) {
			t.Fatalf("lost %q", want)
		}
	}
	if !bytes.Equal(original, readTestRole(t, path+".bak")) {
		t.Fatal("backup lost original bytes")
	}
	afterInfo, _ := os.Stat(path)
	bakInfo, _ := os.Stat(path + ".bak")
	if afterInfo.Mode() != beforeInfo.Mode() || bakInfo.Mode().Perm() != 0600 {
		t.Fatal("unexpected file permissions")
	}
	a, b := afterInfo.Sys().(*syscall.Stat_t), beforeInfo.Sys().(*syscall.Stat_t)
	if a.Uid != b.Uid || a.Gid != b.Gid {
		t.Fatal("changed ownership")
	}
	if _, err = s.update("pgw-c", v.Revision, map[string]any{"apn": "other"}, true); !errors.Is(err, errConfigConflict) {
		t.Fatalf("stale save: %v", err)
	}
	if _, err = s.update("pgw-c", read.Revision, map[string]any{"ue_gateway": "10.10.50.9"}, true); !errors.Is(err, errConfigInput) {
		t.Fatalf("out-of-pool gateway accepted: %v", err)
	}
	if !bytes.Equal(current, readTestRole(t, path)) || !bytes.Equal(original, readTestRole(t, path+".bak")) {
		t.Fatal("failed update changed active configuration or backup")
	}
}

func TestGatewayConfigNativeValidationForEveryRole(t *testing.T) {
	s := testConfigStore(t)
	for role, bad := range map[string]map[string]any{
		"sgw-c": {"allowed_mme": []any{}}, "pgw-c": {"dns_ipv4": []any{"10.77.0.53"}},
		"sgw-u": {"access_gtpu_listen": "10.77.0.31:0"}, "pgw-u": {"s5_gtpu_listen": "10.77.0.41:0"},
	} {
		t.Run(role, func(t *testing.T) {
			v, err := s.get(role)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.update(role, v.Revision, map[string]any{}, false); err != nil {
				t.Fatal(err)
			}
			if _, err := s.update(role, v.Revision, bad, true); !errors.Is(err, errConfigInput) {
				t.Fatalf("native validation: %v", err)
			}
			for _, f := range v.Fields {
				if f.Description == "" || f.Label == "" {
					t.Fatalf("missing field guidance: %+v", f)
				}
			}
		})
	}
}

func TestGatewayConfigFieldAndFileBoundaries(t *testing.T) {
	s := testConfigStore(t)
	path, _ := s.path("pgw-c")
	base := readTestRole(t, path)
	linked := strings.ReplaceAll(string(base), "apn: internet", "apn: &network internet")
	if err := os.WriteFile(path, []byte(linked), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := s.get("pgw-c")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]any{{"subscriber_salt": "replacement"}, {"apn": "changed"}, {"ipv4_link_mtu": 1.25}, {"dns_ipv4": []any{1, 2}}} {
		if _, err := s.update("pgw-c", v.Revision, bad, true); !errors.Is(err, errConfigInput) {
			t.Fatalf("field policy: %v", err)
		}
	}
	if _, err = s.get("unconfigured"); !errors.Is(err, errConfigRole) {
		t.Fatalf("role policy: %v", err)
	}
	if _, err = s.get("../sibling"); !errors.Is(err, errConfigRole) {
		t.Fatalf("role policy: %v", err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if _, err = s.get("pgw-c"); err == nil {
		t.Fatal("followed a symlink instead of selecting a regular role YAML")
	}
}

func TestGatewayConfigMonitorAndRevisionLock(t *testing.T) {
	s := testConfigStore(t)
	const role = "sgw-u"
	v, _ := s.get(role)
	got, err := s.managementEndpoint(role)
	if err != nil || got != "http://10.77.0.31:8081" {
		t.Fatalf("endpoint %q: %v", got, err)
	}
	second, err := newConfigStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	applied := 0
	err = s.withRevision(role, v.Revision, func() error {
		applied++
		_, writeErr := second.update(role, v.Revision, map[string]any{"management_listen": "10.77.0.31:8189"}, true)
		if !errors.Is(writeErr, errConfigConflict) {
			t.Fatalf("concurrent edit during apply: %v", writeErr)
		}
		return nil
	})
	if err != nil || applied != 1 {
		t.Fatal(err)
	}
	if _, err = s.update(role, v.Revision, map[string]any{"management_listen": "10.77.0.31:8189"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.withRevision(role, v.Revision, func() error { applied++; return nil }); !errors.Is(err, errConfigConflict) || applied != 1 {
		t.Fatalf("stale apply: %v", err)
	}
	got, err = s.managementEndpoint(role)
	if err != nil || got != "http://10.77.0.31:8189" {
		t.Fatalf("new address: %s %v", got, err)
	}
	path, _ := s.path(role)
	b := bytes.Replace(readTestRole(t, path), []byte("10.77.0.31:8189"), []byte("example.org:80"), 1)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.managementEndpoint(role); !errors.Is(err, errConfigInput) {
		t.Fatal("monitor accepted an address outside the profile")
	}
}

func TestGatewayConfigPreservesPrivateMetricsURL(t *testing.T) {
	s := testConfigStore(t)
	path, _ := s.path("sgw-c")
	v, _ := s.get("sgw-c")
	if _, err := s.update("sgw-c", v.Revision, map[string]any{"sgwu_metrics_url": "http://10.77.0.45:8081"}, true); err != nil {
		t.Fatal(err)
	}
	data := readTestRole(t, path)
	protected := (&url.URL{Scheme: "https", Host: "10.77.0.45:8081", User: url.UserPassword("fixture-user", "fixture-password")}).String()
	data = bytes.ReplaceAll(data, []byte("http://10.77.0.45:8081"), []byte(protected))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	v, err := s.get("sgw-c")
	if err != nil {
		t.Fatal(err)
	}
	form, _ := json.Marshal(v)
	for _, sensitive := range []string{"sgwu_metrics_url", "fixture-user", "fixture-password"} {
		if bytes.Contains(form, []byte(sensitive)) {
			t.Fatal("a credentialed telemetry URL was included in the form")
		}
	}
	if _, err := s.update("sgw-c", v.Revision, map[string]any{"s11_advertise": "10.77.0.39"}, true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(readTestRole(t, path), []byte(protected)) {
		t.Fatal("a hidden advanced setting was lost")
	}
}
