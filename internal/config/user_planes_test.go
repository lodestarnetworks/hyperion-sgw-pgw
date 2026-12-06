package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// additional SGW-Us need their own name, PFCP peer and
// addresses; selection attributes are checked.
func TestSGWCAdditionalUserPlanes(t *testing.T) {
	base := mustRead(t, filepath.Join("..", "..", "configs", "gateway-lab", "sgw-c.yaml"))
	valid := base + `primary_user_plane: {name: core-a, capacity: 200}
additional_user_planes:
  - name: edge-b
    pfcp_remote: 10.200.30.3:8805
    access_ip: 10.200.40.2
    core_ip: 10.200.50.2
    apns: [internet]
    tacs: [66, 67]
    enb_ids: [74565]
    capacity: 100
`
	value, err := LoadSGWC(writeConfig(t, "planes.yaml", valid+"user_plane_failover_after: 30s\nuser_plane_failover_rate: 40\n"))
	if err != nil {
		t.Fatal(err)
	}
	if value.UserPlaneFailoverAfter != "30s" || value.UserPlaneFailoverRate != 40 {
		t.Fatalf("failover settings %q %d", value.UserPlaneFailoverAfter, value.UserPlaneFailoverRate)
	}
	if value.PrimaryUserPlane.Name != "core-a" || len(value.AdditionalUserPlanes) != 1 || value.AdditionalUserPlanes[0].Name != "edge-b" ||
		value.AdditionalUserPlanes[0].TACs[1] != 67 || value.AdditionalUserPlanes[0].ENBIDs[0] != 74565 || value.AdditionalUserPlanes[0].AccessIP != "10.200.40.2" {
		t.Fatalf("parsed %+v %+v", value.PrimaryUserPlane, value.AdditionalUserPlanes)
	}
	for name, bad := range map[string]string{
		"duplicate name":    strings.Replace(valid, "name: edge-b", "name: core-a", 1),
		"same PFCP peer":    strings.Replace(valid, "10.200.30.3:8805", "10.200.30.2:8805", 1),
		"missing address":   strings.Replace(valid, "core_ip: 10.200.50.2", "core_ip: ''", 1),
		"eNodeB ID too big": strings.Replace(valid, "enb_ids: [74565]", "enb_ids: [1048576]", 1),
		"failover too fast": valid + "user_plane_failover_after: 2s\n",
		"failover rate":     valid + "user_plane_failover_after: 30s\nuser_plane_failover_rate: 5000\n",
		"failover alone":    base + "user_plane_failover_after: 30s\n",
	} {
		if _, err := LoadSGWC(writeConfig(t, "bad.yaml", bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
