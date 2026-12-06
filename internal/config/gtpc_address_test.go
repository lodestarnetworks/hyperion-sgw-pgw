package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestGTPCPrivateTransportFamilies(t *testing.T) {
	for _, tc := range []struct {
		name, role string
		fields     map[string]any
		ok         bool
	}{
		{"S11 only", "sgw-c", map[string]any{"s11_listen": "[fd27:11::1]:2123", "s11_advertise": "fd27:11::1", "allowed_mme": []string{"fd27:11::2"}}, true},
		{"S5 only", "sgw-c", map[string]any{"s5_listen": "[fd27:5::1]:2123", "s5_advertise": "fd27:5::1", "pgw_control": "[fd27:5::2]:2123"}, true},
		{"PGW S5", "pgw-c", map[string]any{"s5_listen": "[fd27:5::2]:2123", "s5_advertise": "fd27:5::2", "allowed_sgw": []string{"fd27:5::1"}}, true},
		{"opposite S11 peer", "sgw-c", map[string]any{"allowed_mme": []string{"fd27:11::2"}}, false},
		{"opposite S5 peer", "pgw-c", map[string]any{"allowed_sgw": []string{"fd27:5::1"}}, false},
		{"unroutable APN peer", "sgw-c", map[string]any{"pgw_routes": []map[string]string{{"apn": "internet", "address": "[fd27:5::2]:2123"}}}, false},
		{"public address", "sgw-c", map[string]any{"s11_listen": "[2001:db8::1]:2123", "s11_advertise": "2001:db8::1", "allowed_mme": []string{"2001:db8::2"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "configs", "gateway-lab", tc.role+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err = yaml.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.fields {
				cfg[k] = v
			}
			b, err = yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), tc.role+".yaml")
			if err = os.WriteFile(p, b, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.role == "sgw-c" {
				_, err = LoadSGWC(p)
			} else {
				_, err = LoadPGWC(p)
			}
			if (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, want %v: %v", err == nil, tc.ok, err)
			}
		})
	}
}
