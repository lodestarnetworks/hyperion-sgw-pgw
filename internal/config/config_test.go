package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPGWCStrictYAML(t *testing.T) {
	path := writeConfig(t, "pgw-c.yaml", `
management_listen: 10.200.60.1:8180
s5_listen: 10.200.10.1:2123
s5_advertise: 10.200.10.1
allowed_sgw: [10.200.10.2]
pfcp_listen: 10.200.20.1:8805
pfcp_advertise: 10.200.20.1
pfcp_remote: 10.200.20.2:8805
pgwu_user_ip: 10.200.30.1
pgwu_qci1_user_ip: 10.200.30.2
apn: lodestartest
ue_pool_prefix: 10.90.0.0/24
ue_gateway: 10.90.0.1
dns_ipv4: [10.200.40.1, 10.200.40.2]
ipv4_link_mtu: 1400
apn_ambr_uplink_bps: 1000000000
apn_ambr_downlink_bps: 2000000000
subscriber_salt: this-is-a-test-salt
state_file: /var/lib/sgw-next/pgw-c.wal
`)
	value, err := LoadPGWC(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.MaxSessions != 1_000_000 || value.PGWUQCI1UserIP != "10.200.30.2" || value.APNAMBRDownlinkBPS != 2_000_000_000 || value.RetransmitTimeout != "1s" ||
		value.StateFile != "/var/lib/sgw-next/pgw-c.wal" || value.StateWALMaxBytes != 1<<30 || value.ReconcileWorkers != 64 {
		t.Fatalf("unexpected defaults or bitrate units: %#v", value)
	}

	flagged := writeConfig(t, "gx-apn.yaml", mustRead(t, path)+"gx_dedicated_rules: true\n")
	v, err := LoadPGWC(flagged)
	if err != nil || len(v.APNProfiles) != 1 || v.APNProfiles[0].GxDedicatedRules == nil || !*v.APNProfiles[0].GxDedicatedRules {
		t.Fatal("legacy APN lost the Gx eligibility flag", err)
	}

	unknown := writeConfig(t, "unknown.yaml", strings.ReplaceAll(mustRead(t, path), "apn: lodestartest", "apn: lodestartest\nunknown_key: true"))
	if _, err := LoadPGWC(unknown); err == nil {
		t.Fatal("strict YAML accepted an unknown key")
	}
	for _, dns := range []string{"8.8.8.8", "127.0.0.1", "224.0.0.1", "169.254.1.1", "::ffff:8.8.8.8"} {
		const original = "dns_ipv4: [10.200.40.1,"
		conf := strings.Replace(mustRead(t, path), original, "dns_ipv4: ["+dns+",", 1)
		_, err := LoadPGWC(writeConfig(t, "dns.yaml", conf))
		if (err == nil) != (dns == "8.8.8.8") {
			t.Fatalf("DNS %s validity: %v", dns, err)
		}
	}
}

func TestLoadSGWCControlState(t *testing.T) {
	path := writeConfig(t, "sgw-c.yaml", `
management_listen: 10.200.60.1:8080
allowed_origins: [http://localhost:3000]
sgwu_metrics_url: http://10.200.60.2:8081
s11_listen: 10.200.10.1:2123
s11_advertise: 10.200.10.1
allowed_mme: [10.200.10.2]
s5_listen: 10.200.20.1:2123
s5_advertise: 10.200.20.1
pgw_control: 10.200.20.2:2123
pgw_routes:
  - apn: IMS
    address: 10.200.20.3:2123
pfcp_listen: 10.200.30.1:8805
pfcp_advertise: 10.200.30.1
pfcp_remote: 10.200.30.2:8805
sgwu_access_ip: 10.200.40.1
sgwu_core_ip: 10.200.50.1
subscriber_salt: this-is-a-test-salt
state_file: /var/lib/sgw-next/sgw-c.wal
`)
	value, err := LoadSGWC(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.HSSSubscribedAPNAMBR {
		t.Fatal("legacy configuration enabled subscribed rate changes")
	}
	rawSGW := mustRead(t, path)
	flag := "hss_subscribed_apn_ambr: true\n"
	if got, err := LoadSGWC(writeConfig(t, "sgwc-subscribed.yaml", flag+rawSGW)); err != nil || !got.HSSSubscribedAPNAMBR {
		t.Fatal("durable subscribed rate configuration rejected", err)
	}
	if _, err := LoadSGWC(writeConfig(t, "sgwc-volatile.yaml", flag+strings.Replace(rawSGW, "state_file: /var/lib/sgw-next/sgw-c.wal", "", 1))); err == nil {
		t.Fatal("volatile subscribed rate configuration accepted")
	}
	if value.StateFile != "/var/lib/sgw-next/sgw-c.wal" || value.StateWALMaxBytes != 1<<30 || value.ReconcileWorkers != 64 ||
		len(value.PGWRoutes) != 1 || value.PGWRoutes[0].APN != "ims" || value.PGWRoutes[0].Address != "10.200.20.3:2123" {
		t.Fatalf("SGW-C state defaults = %#v", value)
	}

	duplicate := writeConfig(t, "sgw-c-duplicate-route.yaml", strings.ReplaceAll(mustRead(t, path),
		"    address: 10.200.20.3:2123", "    address: 10.200.20.3:2123\n  - apn: ims\n    address: 10.200.20.4:2123"))
	if _, err := LoadSGWC(duplicate); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("duplicate APN route error = %v", err)
	}

	invalidAPN := writeConfig(t, "sgw-c-invalid-route-apn.yaml", strings.ReplaceAll(mustRead(t, path), "apn: IMS", "apn: bad_apn"))
	if _, err := LoadSGWC(invalidAPN); err == nil || !strings.Contains(err.Error(), "APN labels") {
		t.Fatalf("invalid APN route error = %v", err)
	}

	publicRoute := writeConfig(t, "sgw-c-public-route.yaml", strings.ReplaceAll(mustRead(t, path), "10.200.20.3:2123", "192.0.2.3:2123"))
	if _, err := LoadSGWC(publicRoute); err == nil || !strings.Contains(err.Error(), "10.0.0.0/8") {
		t.Fatalf("public PGW route error = %v", err)
	}

	loopback := strings.ReplaceAll(mustRead(t, path), "10.200.20.", "127.77.25.")
	if _, err := LoadSGWC(writeConfig(t, "loopback-without-opt-in.yaml", loopback)); err == nil {
		t.Fatal("ordinary SGW-C unexpectedly allowed loopback S5")
	}
	colocated := "s5_colocated: true\n" + loopback
	if _, err := LoadSGWC(writeConfig(t, "colocated-s5.yaml", colocated)); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"127.77.25.1:2123", "s5_advertise: 127.77.25.1", "127.77.25.2:2123", "127.77.25.3:2123"} {
		mixed := strings.Replace(colocated, from, strings.Replace(from, "127.77", "10.77", 1), 1)
		if _, err := LoadSGWC(writeConfig(t, "mixed-s5.yaml", mixed)); err == nil {
			t.Fatalf("colocated S5 accepted a non-loopback address for %s", from)
		}
	}
}

func TestNormalizeReconcileWorkers(t *testing.T) {
	workers := 0
	if err := normalizeReconcileWorkers(&workers); err != nil || workers != 64 {
		t.Fatalf("default reconciliation workers = %d, %v", workers, err)
	}
	for _, invalid := range []int{-1, 1025} {
		workers = invalid
		if err := normalizeReconcileWorkers(&workers); err == nil {
			t.Fatalf("accepted reconciliation worker count %d", invalid)
		}
	}
}

func TestNormalizeControlStateRejectsUnsafeConfiguration(t *testing.T) {
	tests := []struct {
		name string
		path string
		max  int64
	}{
		{name: "relative", path: "state/control.wal"},
		{name: "root", path: "/"},
		{name: "size without path", max: 1 << 20},
		{name: "undersized", path: "/var/lib/sgw-next/control.wal", max: (1 << 20) - 1},
		{name: "negative", path: "/var/lib/sgw-next/control.wal", max: -1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path, max := test.path, test.max
			if err := normalizeControlState(&path, &max); err == nil {
				t.Fatalf("normalizeControlState(%q, %d) succeeded", test.path, test.max)
			}
		})
	}
}

func TestLoadSGWUValidatesTCXFastPath(t *testing.T) {
	base := `
management_listen: 10.200.60.2:8081
pfcp_listen: 10.200.30.2:8805
pfcp_advertise: 10.200.30.2
allowed_sgwc: [10.200.30.1]
access_gtpu_listen: 10.200.40.1:2152
allowed_access_peers: [10.200.40.2]
core_gtpu_listen: 10.200.50.1:2152
allowed_core_peers: [10.200.50.2]
fast_path:
  mode: tcx
  access_interface: sgwaccess0
  core_interface: sgwcore0
  access_neighbours:
    - ip: 10.200.40.2
      mac: 02:00:00:00:40:02
  core_neighbours:
    - ip: 10.200.50.2
      mac: 02:00:00:00:50:02
`
	path := writeConfig(t, "sgw-u-tcx.yaml", base)
	value, err := LoadSGWU(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.FastPath.Mode != "tcx" || value.FastPath.MaxRules != 4_000_000 || value.GTPUBatchSize != 64 {
		t.Fatalf("unexpected TCX defaults %#v", value.FastPath)
	}

	for _, c := range []struct {
		mode      string
		codepoint string
		valid     bool
	}{
		{"tcx", "46", true}, {"tcx", "64", false}, {"xdp", "46", false}, {"off", "46", false},
	} {
		candidate := strings.Replace(base, "mode: tcx", "mode: "+c.mode+"\n  qci1_egress_dscp: "+c.codepoint, 1)
		loaded, err := LoadSGWU(writeConfig(t, "sgwu-qci1-"+c.mode+"-"+c.codepoint+".yaml", candidate))
		if (err == nil) != c.valid || c.valid && loaded.FastPath.QCI1EgressDSCP != 46 {
			t.Fatalf("%s/%s: %v", c.mode, c.codepoint, err)
		}
	}
	mismatch := writeConfig(t, "sgw-u-tcx-mismatch.yaml", strings.ReplaceAll(base, "ip: 10.200.40.2", "ip: 10.200.40.3"))
	if _, err := LoadSGWU(mismatch); err == nil || !strings.Contains(err.Error(), "not an allowed peer") {
		t.Fatalf("mismatched fast-path peer error = %v", err)
	}
	badMAC := writeConfig(t, "sgw-u-tcx-mac.yaml", strings.ReplaceAll(base, "02:00:00:00:40:02", "ff:ff:ff:ff:ff:ff"))
	if _, err := LoadSGWU(badMAC); err == nil || !strings.Contains(err.Error(), "neighbour MAC") {
		t.Fatalf("invalid fast-path MAC error = %v", err)
	}
	sameInterface := writeConfig(t, "sgw-u-tcx-interface.yaml", strings.ReplaceAll(base, "core_interface: sgwcore0", "core_interface: sgwaccess0"))
	if _, err := LoadSGWU(sameInterface); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("same fast-path interface error = %v", err)
	}
	// The pilot's bearer-bound access (anti-spoofing between admitted eNBs)
	// is enforced by the TCX rules too, so the two settings combine.
	bound, err := LoadSGWU(writeConfig(t, "sgw-u-tcx-bound.yaml", base+"require_bearer_access_peer: true\n"))
	if err != nil {
		t.Fatalf("TCX with bearer-bound access: %v", err)
	}
	if !bound.RequireBearerAccessPeer || bound.FastPath.Mode != "tcx" {
		t.Fatalf("unexpected bearer-bound TCX config %#v", bound.FastPath)
	}

	// route_lookup: the kernel FIB replaces the neighbour lists, and the
	// core side may listen on one veth per PGW-U worker namespace.
	routed := strings.Replace(base, `  access_neighbours:
    - ip: 10.200.40.2
      mac: 02:00:00:00:40:02
  core_neighbours:
    - ip: 10.200.50.2
      mac: 02:00:00:00:50:02
`, "  route_lookup: true\n  additional_core_interfaces: [ldsi1, ldsm0]\n", 1)
	value, err = LoadSGWU(writeConfig(t, "sgw-u-routed.yaml", routed+"require_bearer_access_peer: true\n"))
	if err != nil {
		t.Fatalf("route lookup: %v", err)
	}
	if !value.FastPath.RouteLookup || len(value.FastPath.AdditionalCoreInterfaces) != 2 {
		t.Fatalf("unexpected route lookup config %#v", value.FastPath)
	}
	if _, err := LoadSGWU(writeConfig(t, "sgw-u-routed-nb.yaml", base+"  route_lookup: true\n")); err == nil || !strings.Contains(err.Error(), "replaces") {
		t.Fatalf("route lookup with neighbours error = %v", err)
	}
	dup := strings.Replace(routed, "[ldsi1, ldsm0]", "[ldsi1, sgwcore0]", 1)
	if _, err := LoadSGWU(writeConfig(t, "sgw-u-routed-dup.yaml", dup)); err == nil || !strings.Contains(err.Error(), "appear once") {
		t.Fatalf("duplicate interface error = %v", err)
	}
	off := strings.Replace(routed, "mode: tcx", "mode: \"off\"", 1)
	if _, err := LoadSGWU(writeConfig(t, "sgw-u-routed-off.yaml", off)); err == nil {
		t.Fatal("route lookup accepted without tcx")
	}
}

// fast_path.mode: xdp takes every TCX setting plus xdp_attach, which
// defaults to native and is rejected anywhere else.
func TestLoadSGWUValidatesXDPFastPath(t *testing.T) {
	base := `
management_listen: 10.200.60.2:8081
pfcp_listen: 10.200.30.2:8805
pfcp_advertise: 10.200.30.2
allowed_sgwc: [10.200.30.1]
access_gtpu_listen: 10.200.40.1:2152
allowed_access_peers: [10.200.40.2]
core_gtpu_listen: 10.200.50.1:2152
allowed_core_peers: [10.200.50.2]
require_bearer_access_peer: true
fast_path:
  mode: xdp
  access_interface: sgwaccess0
  core_interface: sgwcore0
  route_lookup: true
  additional_core_interfaces: [ldsi1, ldsm0]
`
	value, err := LoadSGWU(writeConfig(t, "sgw-u-xdp.yaml", base))
	if err != nil {
		t.Fatal(err)
	}
	if value.FastPath.Mode != "xdp" || value.FastPath.XDPAttach != "native" || value.FastPath.MaxRules != 4_000_000 || !value.FastPath.RouteLookup {
		t.Fatalf("unexpected XDP defaults %#v", value.FastPath)
	}
	generic, err := LoadSGWU(writeConfig(t, "sgw-u-xdp-generic.yaml", base+"  xdp_attach: generic\n"))
	if err != nil || generic.FastPath.XDPAttach != "generic" {
		t.Fatalf("generic XDP: %v %#v", err, generic.FastPath)
	}
	for name, config := range map[string]string{
		"unknown attachment": base + "  xdp_attach: offload\n",
		"attachment on tcx":  strings.Replace(base, "mode: xdp", "mode: tcx", 1) + "  xdp_attach: native\n",
		"attachment off":     "fast_path:\n  xdp_attach: native\n" + strings.Split(base, "fast_path:")[0],
		"unknown mode":       strings.Replace(base, "mode: xdp", "mode: xdp-offload", 1),
		"scheduler":          base + "pfcp_enterprise_id: 65000\nscheduler: {uplink: {capacity_bps: 3000000000, voice_budget_bps: 100000000, signalling_bps: 50000000}, downlink: {capacity_bps: 3000000000, voice_budget_bps: 100000000, signalling_bps: 50000000}, queue_packets_per_class: 1024, queue_bytes_per_class: 2097152}\n",
		"path echo":          base + "gtpu_path_echo: {access_peers: [10.200.40.2]}\n",
	} {
		if _, err := LoadSGWU(writeConfig(t, "sgw-u-xdp-bad.yaml", config)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadPGWURejectsDevelopmentBackendInProduction(t *testing.T) {
	path := writeConfig(t, "pgw-u.yaml", `
management_listen: 10.200.60.2:8181
apn: lodestartest
pfcp_listen: 10.200.20.2:8805
pfcp_advertise: 10.200.20.2
allowed_pgwc: [10.200.20.1]
s5_gtpu_listen: 10.200.30.1:2152
allowed_sgwu: [10.200.30.2]
tunnel_name: lspgwu0
datapath_backend: userspace-development
production: true
`)
	if _, err := LoadPGWU(path); err == nil || !strings.Contains(err.Error(), "disabled in production") {
		t.Fatalf("production userspace backend error = %v", err)
	}
}

func TestLoadPGWUAcceptsKernelGTPForIsolatedTesting(t *testing.T) {
	path := writeConfig(t, "pgw-u-kernel.yaml", `
management_listen: 10.200.60.2:8181
apn: lodestartest
pfcp_listen: 10.200.20.2:8805
pfcp_advertise: 10.200.20.2
allowed_pgwc: [10.200.20.1]
s5_gtpu_listen: 10.200.30.1:2152
allowed_sgwu: [10.200.30.2]
tunnel_name: lspgwu0
datapath_backend: kernel-gtp
production: false
ue_pool_prefix: 10.201.0.0/16
ue_gateway: 10.201.0.1
kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner
`)
	value, err := LoadPGWU(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.KernelGTPHashSize != 131_072 || value.KernelGTPMTU != 1_400 {
		t.Fatalf("kernel defaults = %#v", value)
	}
	markedKernel := writeConfig(t, "pgw-u-kernel-marker.yaml", mustRead(t, path)+"\ninter_sgw_end_markers: true\n")
	if _, err := LoadPGWU(markedKernel); err == nil || !strings.Contains(err.Error(), "inter_sgw_end_markers requires the tun-multiqueue") {
		t.Fatalf("kernel accepted unsupported marker capability: %v", err)
	}
	missingOwner := writeConfig(t, "pgw-u-kernel-missing-owner.yaml", strings.ReplaceAll(mustRead(t, path), "kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner\n", ""))
	if _, err := LoadPGWU(missingOwner); err == nil || !strings.Contains(err.Error(), "kernel_gtp_ownership_file") {
		t.Fatalf("missing kernel ownership file error = %v", err)
	}
	relativeOwner := writeConfig(t, "pgw-u-kernel-relative-owner.yaml", strings.ReplaceAll(mustRead(t, path), "/var/lib/sgw-next/pgw-u.kernel-owner", "pgw-u.kernel-owner"))
	if _, err := LoadPGWU(relativeOwner); err == nil || !strings.Contains(err.Error(), "absolute file path") {
		t.Fatalf("relative kernel ownership file error = %v", err)
	}

	production := writeConfig(t, "pgw-u-kernel-production.yaml", strings.ReplaceAll(mustRead(t, path), "production: false", "production: true"))
	if _, err := LoadPGWU(production); err == nil || !strings.Contains(err.Error(), "QCI 1") {
		t.Fatalf("kernel production gate error = %v", err)
	}
	productionConfig := strings.ReplaceAll(mustRead(t, path), "production: false", "production: true") + `qci1_s5_gtpu_listen: 10.200.30.3:2152
qci1_tunnel_name: lspgwu1
qci1_kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u-qci1.kernel-owner
state_file: /var/lib/sgw-next/pgw-u.wal
`
	productionReady := writeConfig(t, "pgw-u-kernel-production-ready.yaml", productionConfig)
	ready, err := LoadPGWU(productionReady)
	if err != nil {
		t.Fatal(err)
	}
	if ready.MaxPolicyFilters != 8_000_000 || ready.StateWALMaxBytes != 1<<30 ||
		ready.QCI1RouteTable != 21_521 || ready.QCI1RulePriority != 10_510 ||
		ready.QCI1FirewallMark != 0x4c51_0000 || ready.QCI1FirewallMask != 0xffff_0000 {
		t.Fatalf("production kernel defaults = %#v", ready)
	}
	marked, err := LoadPGWU(writeConfig(t, "kernel-mark.yaml", productionConfig+"kernel_default_dscp: 0\nkernel_qci1_dscp: 46\n"))
	if err != nil || marked.KernelDefaultDSCP == nil || *marked.KernelDefaultDSCP != 0 || marked.KernelQCI1DSCP == nil || *marked.KernelQCI1DSCP != 46 {
		t.Fatalf("kernel socket DSCP profile: %v", err)
	}
	if ready.KernelDefaultDSCP != nil || ready.KernelQCI1DSCP != nil {
		t.Fatal("unconfigured worker requested marking")
	}
	for _, extra := range []string{"kernel_default_dscp: 64", "kernel_qci1_dscp: 46"} {
		if _, err := LoadPGWU(writeConfig(t, "bad-kernel-mark.yaml", mustRead(t, path)+extra+"\n")); err == nil {
			t.Fatalf("unrepresentable socket profile accepted: %s", extra)
		}
	}
	partialQCI1 := writeConfig(t, "pgw-u-kernel-partial-qci1.yaml", mustRead(t, path)+"qci1_tunnel_name: lspgwu1\n")
	if _, err := LoadPGWU(partialQCI1); err == nil || !strings.Contains(err.Error(), "configured together") {
		t.Fatalf("partial QCI 1 config error = %v", err)
	}
}

func TestLoadPGWUAcceptsDisjointMultiAPNPools(t *testing.T) {
	base := `
management_listen: 10.200.60.2:8181
pfcp_listen: 10.200.20.2:8805
pfcp_advertise: 10.200.20.2
allowed_pgwc: [10.200.20.1]
s5_gtpu_listen: 10.200.30.1:2152
allowed_sgwu: [10.200.30.2]
tunnel_name: lspgwu0
datapath_backend: kernel-gtp
production: false
ue_pools:
  - apn: internet
    ue_pool_prefix: 10.45.0.0/16
    ue_gateway: 10.45.0.1
  - apn: IMS
    ue_pool_prefix: 10.46.0.0/16
    ue_gateway: 10.46.0.1
kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner
`
	path := writeConfig(t, "pgw-u-multi-pool.yaml", base)
	value, err := LoadPGWU(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(value.UEPools) != 2 || value.UEPools[0].APN != "internet" || value.UEPools[1].APN != "ims" ||
		value.UEPools[1].UEPoolPrefix != "10.46.0.0/16" {
		t.Fatalf("normalized PGW-U pools = %#v", value.UEPools)
	}
	overlapConfig := strings.ReplaceAll(base, "10.46.0.0/16", "10.45.1.0/24")
	overlapConfig = strings.ReplaceAll(overlapConfig, "10.46.0.1", "10.45.1.1")
	overlap := writeConfig(t, "pgw-u-overlap.yaml", overlapConfig)
	if _, err := LoadPGWU(overlap); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlapping pool error = %v", err)
	}
	legacyMix := writeConfig(t, "pgw-u-legacy-mix.yaml", base+"apn: legacy\nue_pool_prefix: 10.47.0.0/16\nue_gateway: 10.47.0.1\n")
	if _, err := LoadPGWU(legacyMix); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("mixed legacy/multi-pool error = %v", err)
	}
}

func TestLoadPGWUValidatesDurableStatePath(t *testing.T) {
	base := `
management_listen: 10.200.60.2:8181
apn: lodestartest
pfcp_listen: 10.200.20.2:8805
pfcp_advertise: 10.200.20.2
allowed_pgwc: [10.200.20.1]
s5_gtpu_listen: 10.200.30.1:2152
allowed_sgwu: [10.200.30.2]
tunnel_name: lspgwu0
datapath_backend: kernel-gtp
production: false
ue_pool_prefix: 10.201.0.0/16
ue_gateway: 10.201.0.1
kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner
state_file: /var/lib/sgw-next/pgw-u.wal
`
	path := writeConfig(t, "pgw-u-state.yaml", base)
	value, err := LoadPGWU(path)
	if err != nil {
		t.Fatal(err)
	}
	if value.StateWALMaxBytes != 1<<30 || value.StateFile != "/var/lib/sgw-next/pgw-u.wal" {
		t.Fatalf("state defaults = %#v", value)
	}
	relative := writeConfig(t, "pgw-u-relative-state.yaml", strings.ReplaceAll(base, "/var/lib/sgw-next/pgw-u.wal", "state/pgw-u.wal"))
	if _, err := LoadPGWU(relative); err == nil || !strings.Contains(err.Error(), "absolute file path") {
		t.Fatalf("relative state path error = %v", err)
	}
}

func TestLoadPGWCRejectsNonLodestarAddressing(t *testing.T) {
	path := writeConfig(t, "bad.yaml", `
management_listen: 10.200.60.1:8180
s5_listen: 10.200.10.1:2123
s5_advertise: 172.16.0.1
allowed_sgw: [10.200.10.2]
pfcp_listen: 10.200.20.1:8805
pfcp_advertise: 10.200.20.1
pfcp_remote: 10.200.20.2:8805
pgwu_user_ip: 10.200.30.1
apn: lodestartest
ue_pool_prefix: 10.90.0.0/24
ue_gateway: 10.90.0.1
dns_ipv4: [10.200.40.1, 10.200.40.2]
apn_ambr_uplink_bps: 1000000000
apn_ambr_downlink_bps: 2000000000
subscriber_salt: this-is-a-test-salt
`)
	if _, err := LoadPGWC(path); err == nil || !strings.Contains(err.Error(), "10.0.0.0/8") {
		t.Fatalf("non-10.x addressing error = %v", err)
	}
}

func TestLoadPGWCPolicyEndpointSecurity(t *testing.T) {
	base := `
management_listen: 10.200.60.1:8180
s5_listen: 10.200.10.1:2123
s5_advertise: 10.200.10.1
allowed_sgw: [10.200.10.2]
pfcp_listen: 10.200.20.1:8805
pfcp_advertise: 10.200.20.1
pfcp_remote: 10.200.20.2:8805
pgwu_user_ip: 10.200.30.1
apn: lodestartest
ue_pool_prefix: 10.90.0.0/24
ue_gateway: 10.90.0.1
dns_ipv4: [10.200.40.1, 10.200.40.2]
apn_ambr_uplink_bps: 1000000000
apn_ambr_downlink_bps: 2000000000
subscriber_salt: this-is-a-test-salt
`
	loopback := writeConfig(t, "pgw-c-policy-loopback.yaml", base+`
policy_listen: 127.0.0.1:8182
policy_auth_token_file: /run/credentials/pgw-c/policy-token
`)
	value, err := LoadPGWC(loopback)
	if err != nil {
		t.Fatal(err)
	}
	if value.PolicyMaxBodyBytes != 64<<10 || value.PolicyMaxInFlight != 64 {
		t.Fatalf("policy defaults = body %d in-flight %d", value.PolicyMaxBodyBytes, value.PolicyMaxInFlight)
	}

	remoteWithoutTLS := writeConfig(t, "pgw-c-policy-plaintext.yaml", strings.ReplaceAll(mustRead(t, loopback), "127.0.0.1:8182", "10.200.60.1:8182"))
	if _, err := LoadPGWC(remoteWithoutTLS); err == nil || !strings.Contains(err.Error(), "mutual TLS") {
		t.Fatalf("remote plaintext policy error = %v", err)
	}
	remoteMTLS := writeConfig(t, "pgw-c-policy-mtls.yaml", mustRead(t, remoteWithoutTLS)+`
policy_tls_cert_file: /etc/hyperion/policy-server.crt
policy_tls_key_file: /run/credentials/pgw-c/policy-server.key
policy_tls_client_ca_file: /etc/hyperion/policy-client-ca.crt
`)
	if _, err := LoadPGWC(remoteMTLS); err != nil {
		t.Fatalf("remote mTLS policy config: %v", err)
	}
	partialTLS := writeConfig(t, "pgw-c-policy-partial-tls.yaml", mustRead(t, loopback)+`
policy_tls_cert_file: /etc/hyperion/policy-server.crt
`)
	if _, err := LoadPGWC(partialTLS); err == nil || !strings.Contains(err.Error(), "configured together") {
		t.Fatalf("partial policy TLS error = %v", err)
	}
	missingListen := writeConfig(t, "pgw-c-policy-missing-listen.yaml", base+`
policy_auth_token_file: /run/credentials/pgw-c/policy-token
`)
	if _, err := LoadPGWC(missingListen); err == nil || !strings.Contains(err.Error(), "require policy_listen") {
		t.Fatalf("missing policy listen error = %v", err)
	}
}

func TestPGWConfigsRejectReserved3GPPEnterpriseID(t *testing.T) {
	pgwc := writeConfig(t, "pgw-c-reserved-enterprise.yaml", `
management_listen: 10.200.60.1:8180
s5_listen: 10.200.10.1:2123
s5_advertise: 10.200.10.1
allowed_sgw: [10.200.10.2]
pfcp_listen: 10.200.20.1:8805
pfcp_advertise: 10.200.20.1
pfcp_remote: 10.200.20.2:8805
pfcp_enterprise_id: 10415
pgwu_user_ip: 10.200.30.1
apn: lodestartest
ue_pool_prefix: 10.90.0.0/24
ue_gateway: 10.90.0.1
dns_ipv4: [10.200.40.1, 10.200.40.2]
apn_ambr_uplink_bps: 1000000000
apn_ambr_downlink_bps: 2000000000
subscriber_salt: this-is-a-test-salt
`)
	if _, err := LoadPGWC(pgwc); err == nil || !strings.Contains(err.Error(), "reserved for 3GPP") {
		t.Fatalf("PGW-C reserved enterprise ID error = %v", err)
	}

	pgwu := writeConfig(t, "pgw-u-reserved-enterprise.yaml", `
management_listen: 10.200.60.2:8181
apn: lodestartest
pfcp_listen: 10.200.20.2:8805
pfcp_advertise: 10.200.20.2
pfcp_enterprise_id: 10415
allowed_pgwc: [10.200.20.1]
s5_gtpu_listen: 10.200.30.1:2152
allowed_sgwu: [10.200.30.2]
tunnel_name: lspgwu0
datapath_backend: userspace-development
`)
	if _, err := LoadPGWU(pgwu); err == nil || !strings.Contains(err.Error(), "reserved for 3GPP") {
		t.Fatalf("PGW-U reserved enterprise ID error = %v", err)
	}
}

func writeConfig(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(strings.TrimSpace(contents)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

func TestPGWCWorkerPools(t *testing.T) {
	const document = `
management_listen: 10.1.1.1:8180
s5_listen: 10.2.1.1:2123
s5_advertise: 10.2.1.1
allowed_sgw: [10.2.1.2]
apn: pilot
dns_ipv4: [10.3.0.1,10.3.0.2]
apn_ambr_uplink_bps: 1000000
apn_ambr_downlink_bps: 1000000
subscriber_salt: this-is-a-test-salt
pgwu_workers:
  - {pfcp_listen: "10.4.1.1:8805", pfcp_advertise: 10.4.1.1, pfcp_remote: "10.4.1.2:8805", pgwu_user_ip: 10.5.1.1, ue_pool_prefix: 10.90.1.0/24, ue_gateway: 10.90.1.1}
  - {pfcp_listen: "10.4.2.1:8805", pfcp_advertise: 10.4.2.1, pfcp_remote: "10.4.2.2:8805", pgwu_user_ip: 10.5.2.1, ue_pool_prefix: 10.90.2.0/24, ue_gateway: 10.90.2.1}
`
	loaded, err := LoadPGWC(writeConfig(t, "valid.yaml", document))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Workers) != 2 || loaded.Workers[1].UEGateway != "10.90.2.1" || loaded.PFCPRemote != loaded.Workers[0].PFCPRemote || loaded.APNProfiles[0].APN != "pilot" {
		t.Fatal("worker config lost endpoints or policy")
	}
	loopback := strings.NewReplacer("10.2.1.1", "127.77.24.1", "10.2.1.2", "127.0.0.3").Replace(document)
	if _, err := LoadPGWC(writeConfig(t, "loopback.yaml", loopback)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPGWC(writeConfig(t, "loopback-worker.yaml", strings.ReplaceAll(loopback, "10.5.1.1", "127.0.0.8"))); err == nil {
		t.Fatal("worker GTP-U accepted loopback")
	}
	for label, edit := range map[string][2]string{
		"overlapping pools":            {"10.90.2.", "10.90.1."},
		"duplicate remote":             {"10.4.2.2:8805", "10.4.1.2:8805"},
		"duplicate local":              {"10.4.2.1:8805", "10.4.1.1:8805"},
		"overlapping local and remote": {"10.4.2.2:8805", "10.4.1.1:8805"},
		"duplicate node":               {"pfcp_advertise: 10.4.2.1", "pfcp_advertise: 10.4.1.1"},
		"duplicate user IP":            {"10.5.2.1", "10.5.1.1"},
		"bad IP":                       {"10.5.2.1", "192.0.2.1"},
		"gateway outside pool":         {"10.90.2.1}", "10.91.2.1}"},
		"unusable gateway":             {"10.90.2.1}", "10.90.2.255}"},
		"conflicting single worker":    {"apn: pilot", "apn: pilot\npfcp_remote: 10.1.1.2:8805"},
	} {
		t.Run(label, func(t *testing.T) {
			_, err := LoadPGWC(writeConfig(t, "bad.yaml", strings.ReplaceAll(document, edit[0], edit[1])))
			if err == nil {
				t.Fatal("accepted invalid worker config")
			}
		})
	}
}

// arp_preemption_encoding defaults to legacy and only accepts legacy or 3gpp.
func TestARPPreemptionEncodingSetting(t *testing.T) {
	pgw := writeConfig(t, "pgw-c-arp.yaml", `
management_listen: 10.200.60.1:8180
s5_listen: 10.200.10.1:2123
s5_advertise: 10.200.10.1
allowed_sgw: [10.200.10.2]
pfcp_listen: 10.200.20.1:8805
pfcp_advertise: 10.200.20.1
pfcp_remote: 10.200.20.2:8805
pgwu_user_ip: 10.200.30.1
apn: lodestartest
ue_pool_prefix: 10.90.0.0/24
ue_gateway: 10.90.0.1
dns_ipv4: [10.200.40.1, 10.200.40.2]
apn_ambr_uplink_bps: 1000000000
apn_ambr_downlink_bps: 2000000000
subscriber_salt: this-is-a-test-salt
`)
	sgw := writeConfig(t, "sgw-c-arp.yaml", `
management_listen: 10.200.60.1:8080
allowed_origins: [http://localhost:3000]
sgwu_metrics_url: http://10.200.60.2:8081
s11_listen: 10.200.10.1:2123
s11_advertise: 10.200.10.1
allowed_mme: [10.200.10.2]
s5_listen: 10.200.20.1:2123
s5_advertise: 10.200.20.1
pgw_control: 10.200.20.2:2123
pfcp_listen: 10.200.30.1:8805
pfcp_advertise: 10.200.30.1
pfcp_remote: 10.200.30.2:8805
sgwu_access_ip: 10.200.40.1
sgwu_core_ip: 10.200.50.1
subscriber_salt: this-is-a-test-salt
`)
	if value, err := LoadPGWC(pgw); err != nil || value.ARPPreemptionEncoding != "" {
		t.Fatalf("PGW-C default = %q, %v", value.ARPPreemptionEncoding, err)
	}
	if value, err := LoadSGWC(sgw); err != nil || value.ARPPreemptionEncoding != "" {
		t.Fatalf("SGW-C default = %q, %v", value.ARPPreemptionEncoding, err)
	}
	for setting, valid := range map[string]bool{"legacy": true, "3gpp": true, "standard": false} {
		line := "\narp_preemption_encoding: " + setting + "\n"
		_, pgwErr := LoadPGWC(writeConfig(t, "pgw-c-arp-"+setting+".yaml", mustRead(t, pgw)+line))
		_, sgwErr := LoadSGWC(writeConfig(t, "sgw-c-arp-"+setting+".yaml", mustRead(t, sgw)+line))
		if (pgwErr == nil) != valid || (sgwErr == nil) != valid {
			t.Fatalf("arp_preemption_encoding %q: PGW-C %v, SGW-C %v", setting, pgwErr, sgwErr)
		}
	}
}

func TestPGWCInterSGWEndMarkersRequireDurableProfile(t *testing.T) {
	raw := mustRead(t, "../../configs/gateway-lab/pgw-c.yaml")
	legacy := "inter_sgw_end_markers: true\n" + raw
	path := writeConfig(t, "markers.yaml", legacy)
	cfg, err := LoadPGWC(path)
	if err != nil || !cfg.InterSGWEndMarkers || len(cfg.APNProfiles) != 1 || !cfg.APNProfiles[0].InterSGWEndMarkers {
		t.Fatalf("single APN profile %v", err)
	}
	if _, err = LoadPGWC(writeConfig(t, "no-wal.yaml", strings.Replace(legacy, "state_file: /var/lib/sgw-next-lab/pgw-c.wal", "", 1))); err == nil {
		t.Fatal("enabled marker profile without durable state")
	}
	first, last := strings.Index(raw, "apn: lodestartest"), strings.Index(raw, "subscriber_salt:")
	body := strings.Split(strings.TrimSpace(raw[first:last]), "\n")
	block := "apn_profiles:\n  - inter_sgw_end_markers: true\n    " + strings.Join(body, "\n    ") + "\n"
	second := strings.ReplaceAll(strings.Join(body, "\n    "), "lodestartest", "ims")
	second = strings.ReplaceAll(second, "10.90.0.", "10.90.1.")
	block += "  - " + second + "\n"
	two := raw[:first] + block + raw[last:]
	cfg, err = LoadPGWC(writeConfig(t, "two.yaml", two))
	if err != nil || len(cfg.APNProfiles) != 2 || !cfg.APNProfiles[0].InterSGWEndMarkers || cfg.APNProfiles[1].InterSGWEndMarkers {
		t.Fatalf("mixed APN rollout %v", err)
	}
	if _, err = LoadPGWC(writeConfig(t, "two-no-wal.yaml", strings.Replace(two, "state_file: /var/lib/sgw-next-lab/pgw-c.wal", "", 1))); err == nil {
		t.Fatal("explicit profile bypassed durability gate")
	}
}

func TestPGWCDedicatedCommandNeedsDurableState(t *testing.T) {
	raw := mustRead(t, "../../configs/gateway-lab/pgw-c.yaml")
	enabled := "mme_dedicated_bearer_delete: true\n" + raw
	if cfg, err := LoadPGWC(writeConfig(t, "command.yaml", enabled)); err != nil || !cfg.MMEDedicatedBearerDelete {
		t.Fatal("could not commission durable static bearer command", err)
	}
	noWAL := strings.Split(enabled, "\n")
	for i, line := range noWAL {
		if strings.HasPrefix(line, "state_file:") {
			noWAL[i] = ""
		}
	}
	if _, err := LoadPGWC(writeConfig(t, "no-wal.yaml", strings.Join(noWAL, "\n"))); err == nil {
		t.Fatal("enabled volatile dedicated command")
	}
}

func TestSGWExplicitPGWControlEndpoints(t *testing.T) {
	c := SGWC{PGWControl: "10.241.2.1:2123", PGWRoutes: []SGWCPGWRoute{{APN: "ims", Address: "10.241.2.2:2123"}}}
	base := []string{c.PGWControl, c.PGWRoutes[0].Address}
	for _, tc := range []struct {
		name string
		list []string
		ok   bool
	}{
		{"legacy", nil, true},
		{"empty explicit list", []string{}, false},
		{"both routes and explicit alias", append(append([]string{}, base...), "10.242.2.2:3123"), true},
		{"missing IMS route", base[:1], false},
		{"ambiguous F-TEID port", append(append([]string{}, base...), "10.241.2.2:3123"), false},
		{"default wrong port", []string{"10.241.2.1:3123", base[1]}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.AllowedPGWControlPeers = tc.list
			got, err := c.PGWControlPeers()
			if (err == nil) != tc.ok || tc.ok && len(got) != len(tc.list) {
				t.Fatalf("resolved %d peer(s), error %v", len(got), err)
			}
		})
	}
}

func TestPGWUECNProfile(t *testing.T) {
	base := `
management_listen: 10.220.6.1:8181
apn: internet
pfcp_listen: 10.220.6.2:8805
pfcp_advertise: 10.220.6.2
allowed_pgwc: [10.220.6.3]
s5_gtpu_listen: 10.220.6.4:2152
allowed_sgwu: [10.220.6.5, 10.220.6.6]
tunnel_name: ecnlab
gtpu_workers: 2
state_file: /var/lib/sgw-next/ecn-test.wal
ue_pool_prefix: 10.201.0.0/16
ue_gateway: 10.201.0.1
kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner
`
	for _, c := range []struct {
		name, backend, profile string
		valid                  bool
	}{
		{"legacy", "tun-multiqueue", "", true},
		{"receive", "tun-multiqueue", "decapsulate: true", true},
		{"normal", "tun-multiqueue", "decapsulate: true, normal_sgwu_peers: [10.220.6.5]", true},
		{"send-only", "tun-multiqueue", "normal_sgwu_peers: [10.220.6.5]", false},
		{"unlisted", "tun-multiqueue", "decapsulate: true, normal_sgwu_peers: [10.220.6.7]", false},
		{"duplicate", "tun-multiqueue", "decapsulate: true, normal_sgwu_peers: [10.220.6.5, 10.220.6.5]", false},
		{"kernel", "kernel-gtp", "decapsulate: true", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := base + "datapath_backend: " + c.backend + "\ngtpu_ecn: {" + c.profile + "}\n"
			if _, err := LoadPGWU(writeConfig(t, "pgwu.yaml", cfg)); (err == nil) != c.valid {
				t.Fatalf("valid=%t: %v", c.valid, err)
			}
		})
	}
}

// The TCX fast path accelerates the portable PGW-U only, on IPv4 S5-U.
func TestPGWUFastPath(t *testing.T) {
	base := `
management_listen: 10.220.6.1:8181
apn: internet
pfcp_listen: 10.220.6.2:8805
pfcp_advertise: 10.220.6.2
allowed_pgwc: [10.220.6.3]
s5_gtpu_listen: 10.220.6.4:2152
allowed_sgwu: [10.220.6.5]
tunnel_name: fastlab
gtpu_workers: 2
state_file: /var/lib/sgw-next/fast-test.wal
ue_pool_prefix: 10.201.0.0/16
ue_gateway: 10.201.0.1
kernel_gtp_ownership_file: /var/lib/sgw-next/pgw-u.kernel-owner
`
	for _, c := range []struct {
		name, backend, fast string
		valid               bool
	}{
		{"off by default", "tun-multiqueue", "", true},
		{"tcx", "tun-multiqueue", "fast_path: {mode: tcx, interfaces: [uepeer]}", true},
		{"dedicated bearer TFT", "tun-multiqueue", "fast_path: {mode: tcx, interfaces: [uepeer], dedicated_bearers: true}", true},
		{"dedicated bearer TFT without mode", "tun-multiqueue", "fast_path: {dedicated_bearers: true}", false},
		{"two interfaces", "tun-multiqueue", "fast_path: {mode: tcx, interfaces: [s5pgw0, sgi0]}", true},
		{"no interfaces", "tun-multiqueue", "fast_path: {mode: tcx}", false},
		{"duplicate", "tun-multiqueue", "fast_path: {mode: tcx, interfaces: [uepeer, uepeer]}", false},
		{"bad name", "tun-multiqueue", "fast_path: {mode: tcx, interfaces: [\"a/b\"]}", false},
		{"interfaces without tcx", "tun-multiqueue", "fast_path: {interfaces: [uepeer]}", false},
		{"unknown mode", "tun-multiqueue", "fast_path: {mode: xdp-offload, interfaces: [uepeer]}", false},
		{"xdp", "tun-multiqueue", "fast_path: {mode: xdp, interfaces: [uepeer]}", true},
		{"xdp generic", "tun-multiqueue", "fast_path: {mode: xdp, xdp_attach: generic, interfaces: [uepeer]}", true},
		{"xdp unknown attachment", "tun-multiqueue", "fast_path: {mode: xdp, xdp_attach: offload, interfaces: [uepeer]}", false},
		{"attachment on tcx", "tun-multiqueue", "fast_path: {mode: tcx, xdp_attach: native, interfaces: [uepeer]}", false},
		{"attachment without a mode", "tun-multiqueue", "fast_path: {xdp_attach: native}", false},
		{"xdp kernel backend", "kernel-gtp", "fast_path: {mode: xdp, interfaces: [uepeer]}", false},
		{"xdp end markers", "tun-multiqueue", "inter_sgw_end_markers: true\nfast_path: {mode: xdp, interfaces: [uepeer]}", false},
		{"kernel backend", "kernel-gtp", "fast_path: {mode: tcx, interfaces: [uepeer]}", false},
		{"end markers", "tun-multiqueue", "inter_sgw_end_markers: true\nfast_path: {mode: tcx, interfaces: [uepeer]}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := base + "datapath_backend: " + c.backend + "\n" + c.fast + "\n"
			value, err := LoadPGWU(writeConfig(t, "pgwu.yaml", cfg))
			if (err == nil) != c.valid {
				t.Fatalf("valid=%t: %v", c.valid, err)
			}
			if err == nil && c.fast == "" && value.FastPath.Mode != "off" {
				t.Fatalf("default mode %q, want off", value.FastPath.Mode)
			}
		})
	}
	ipv6 := strings.ReplaceAll(base, "s5_gtpu_listen: 10.220.6.4:2152", "s5_gtpu_listen: '[fd42::4]:2152'")
	ipv6 = strings.ReplaceAll(ipv6, "allowed_sgwu: [10.220.6.5]", "allowed_sgwu: ['fd42::5']")
	cfg := ipv6 + "datapath_backend: tun-multiqueue\nfast_path: {mode: tcx, interfaces: [uepeer]}\n"
	if _, err := LoadPGWU(writeConfig(t, "pgwu6.yaml", cfg)); err == nil {
		t.Fatal("IPv6 S5-U accepted for the IPv4 fast path")
	}
}
