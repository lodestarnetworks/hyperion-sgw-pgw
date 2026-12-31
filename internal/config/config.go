// Package config loads strict YAML configuration for the CUPS processes. JSON
// remains readable during migration so the running SGW can be upgraded without
// an unsafe flag day.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// applyQCIDSCPProfile maps the service examples in 3GPP TS 23.203 table
// 6.1.7 to selected DiffServ classes in RFC 4594 section 2.3. The mapping
// is operator policy. A configured zero is an explicit CS0 override.
func applyQCIDSCPProfile(profile string, table *pfcp.QCIDSCP) error {
	if err := (*table).Validate(); err != nil {
		return err
	}
	switch profile {
	case "":
		return nil
	case "rfc4594":
		resolved := pfcp.QCIDSCP{1: 46, 2: 34, 3: 32, 4: 26, 5: 40}
		maps.Copy(resolved, *table)
		*table = resolved
		return nil
	default:
		return fmt.Errorf("config: unknown qci_dscp_profile %q", profile)
	}
}

type SGWU struct {
	// LoadControl reports PFCP load and overload to SGW-Cs that ask for it
	// (TS 29.244 clauses 6.2.3, 6.2.4); the load is the share of
	// max_sessions in use.
	LoadControl bool `json:"loadControl,omitempty" yaml:"load_control,omitempty"`
	// SiteAccessPrefixes permits S1-U addresses in these RFC 1918 subnets as
	// well as in 10.0.0.0/8, for eNodeBs on an ordinary LAN. AllowedAccessPeers
	// takes eNodeB addresses and, in CIDR notation, subnets; see AccessPeers.
	SiteAccessPrefixes          []netip.Prefix    `json:"siteAccessPrefixes,omitempty" yaml:"site_access_prefixes,omitempty"`
	SiteControlPrefixes         []netip.Prefix    `json:"siteControlPrefixes,omitempty" yaml:"site_control_prefixes,omitempty"`
	PFCPDSCP                    uint8             `json:"pfcpDscp,omitempty" yaml:"pfcp_dscp,omitempty"`
	GTPUPathEcho                *GTPUPathEcho     `json:"gtpuPathEcho,omitempty" yaml:"gtpu_path_echo,omitempty"`
	Scheduler                   *SGWUScheduler    `json:"scheduler,omitempty" yaml:"scheduler,omitempty"`
	ManagementListen            string            `json:"managementListen" yaml:"management_listen"`
	DebugListen                 string            `json:"debugListen" yaml:"debug_listen"`
	AllowedOrigins              []string          `json:"allowedOrigins" yaml:"allowed_origins"`
	PFCPListen                  string            `json:"pfcpListen" yaml:"pfcp_listen"`
	PFCPAdvertise               string            `json:"pfcpAdvertise" yaml:"pfcp_advertise"`
	PFCPEnterpriseID            uint16            `json:"pfcpEnterpriseId" yaml:"pfcp_enterprise_id"`
	AllowedSGWC                 []string          `json:"allowedSgwc" yaml:"allowed_sgwc"`
	AccessGTPUListen            string            `json:"accessGtpuListen" yaml:"access_gtpu_listen"`
	RequireBearerAccessPeer     bool              `json:"requireBearerAccessPeer" yaml:"require_bearer_access_peer"`
	AllowedAccessPeers          []string          `json:"allowedAccessPeers" yaml:"allowed_access_peers"`
	CoreGTPUListen              string            `json:"coreGtpuListen" yaml:"core_gtpu_listen"`
	EnforceCorePeerDestinations bool              `json:"enforceCorePeerDestinations,omitempty" yaml:"enforce_core_peer_destinations,omitempty"`
	AllowedCorePeers            []string          `json:"allowedCorePeers" yaml:"allowed_core_peers"`
	SocketBufferBytes           int               `json:"socketBufferBytes" yaml:"socket_buffer_bytes"`
	GTPUWorkers                 int               `json:"gtpuWorkers" yaml:"gtpu_workers"`
	GTPUBatchSize               int               `json:"gtpuBatchSize" yaml:"gtpu_batch_size"`
	QERBurstDuration            string            `json:"qerBurstDuration" yaml:"qer_burst_duration"`
	ReportQueueSize             int               `json:"downlinkReportQueueSize" yaml:"downlink_report_queue_size"`
	ReportSuppression           string            `json:"downlinkReportSuppression" yaml:"downlink_report_suppression"`
	ReportTimeout               string            `json:"downlinkReportTimeout" yaml:"downlink_report_timeout"`
	AssociationTimeout          string            `json:"associationTimeout" yaml:"association_timeout"`
	GraceWindow                 string            `json:"associationGraceWindow" yaml:"association_grace_window"`
	RetransmitTimeout           string            `json:"retransmitTimeout" yaml:"retransmit_timeout"`
	MaxRetransmits              int               `json:"maxRetransmits" yaml:"max_retransmits"`
	MaxSessions                 int               `json:"maxSessions" yaml:"max_sessions"`
	DownlinkBuffering           []SGWUBufferClass `json:"downlinkBuffering" yaml:"downlink_buffering"`
	FastPath                    SGWUFastPath      `json:"fastPath" yaml:"fast_path"`
}

type SGWUBufferClass struct {
	QCI                 uint8  `json:"qci" yaml:"qci"`
	MaxPackets          int    `json:"maxPackets" yaml:"max_packets"`
	MaxBytes            int64  `json:"maxBytes" yaml:"max_bytes"`
	MaxPacketsPerBearer int    `json:"maxPacketsPerBearer" yaml:"max_packets_per_bearer"`
	HoldTime            string `json:"holdTime" yaml:"hold_time"`
}

type SGWUFastPath struct {
	// QCI1EgressDSCP admits QCI 1 into TCX only with an explicit matching FAR marking.
	QCI1EgressDSCP   uint8                   `json:"qci1EgressDscp,omitempty" yaml:"qci1_egress_dscp,omitempty"`
	Mode             string                  `json:"mode" yaml:"mode"`
	AccessInterface  string                  `json:"accessInterface" yaml:"access_interface"`
	CoreInterface    string                  `json:"coreInterface" yaml:"core_interface"`
	MaxRules         int                     `json:"maxRules" yaml:"max_rules"`
	AccessNeighbours []SGWUFastPathNeighbour `json:"accessNeighbours" yaml:"access_neighbours"`
	CoreNeighbours   []SGWUFastPathNeighbour `json:"coreNeighbours" yaml:"core_neighbours"`
	// RouteLookup resolves every packet's egress device and MACs with the
	// kernel FIB instead of the neighbour lists, which must then be empty.
	RouteLookup bool `json:"routeLookup,omitempty" yaml:"route_lookup,omitempty"`
	// Additional ingress interfaces per side, for example one veth per
	// PGW-U worker namespace on the core side.
	AdditionalAccessInterfaces []string `json:"additionalAccessInterfaces,omitempty" yaml:"additional_access_interfaces,omitempty"`
	AdditionalCoreInterfaces   []string `json:"additionalCoreInterfaces,omitempty" yaml:"additional_core_interfaces,omitempty"`
	// XDPAttach selects native (driver) or generic (skb) XDP with mode:
	// xdp. Native is the default and never falls back to generic.
	XDPAttach string `json:"xdpAttach,omitempty" yaml:"xdp_attach,omitempty"`
}

type SGWUFastPathNeighbour struct {
	IP  string `json:"ip" yaml:"ip"`
	MAC string `json:"mac" yaml:"mac"`
}

type SGWC struct {
	// PFCPLoadControl asks each SGW-U for its PFCP load and overload
	// (LOAD and OVRL in CP Function Features, TS 29.244 clause 8.2.58).
	PFCPLoadControl bool `json:"pfcpLoadControl,omitempty" yaml:"pfcp_load_control,omitempty"`
	// PrimaryUserPlane names and restricts the SGW-U at pfcp_remote;
	// AdditionalUserPlanes are further SGW-Us.
	PrimaryUserPlane     *SGWCUserPlaneSelection `json:"primaryUserPlane,omitempty" yaml:"primary_user_plane,omitempty"`
	AdditionalUserPlanes []SGWCUserPlane         `json:"additionalUserPlanes,omitempty" yaml:"additional_user_planes,omitempty"`
	// UserPlaneFailoverAfter releases the PDN connections of an SGW-U whose
	// association stayed lost this long (TS 23.007 clause 16.1A.4), at
	// UserPlaneFailoverRate PDNs per second.
	UserPlaneFailoverAfter string `json:"userPlaneFailoverAfter,omitempty" yaml:"user_plane_failover_after,omitempty"`
	UserPlaneFailoverRate  int    `json:"userPlaneFailoverRate,omitempty" yaml:"user_plane_failover_rate,omitempty"`

	SiteControlPrefixes      []netip.Prefix     `json:"siteControlPrefixes,omitempty" yaml:"site_control_prefixes,omitempty"`
	SiteAccessPrefixes       []netip.Prefix     `json:"siteAccessPrefixes,omitempty" yaml:"site_access_prefixes,omitempty"` // for sgwu_access_ip; see SGWU
	GTPCPriorityDSCP         gtpv2.PriorityDSCP `json:"gtpcPriorityDscp,omitempty" yaml:"gtpc_priority_dscp,omitempty"`
	PFCPDSCP                 uint8              `json:"pfcpDscp,omitempty" yaml:"pfcp_dscp,omitempty"`
	GTPCDSCP                 uint8              `json:"gtpcDscp,omitempty" yaml:"gtpc_dscp,omitempty"`
	QCIDSCPProfile           string             `yaml:"qci_dscp_profile,omitempty" json:"qciDscpProfile,omitempty"`
	QCIDSCP                  pfcp.QCIDSCP       `yaml:"qci_dscp,omitempty" json:"qciDscp,omitempty"`
	DrainInventoryListen     string             `yaml:"drain_inventory_listen,omitempty" json:"drainInventoryListen,omitempty"`
	ManagementListen         string             `json:"managementListen" yaml:"management_listen"`
	AllowedOrigins           []string           `json:"allowedOrigins" yaml:"allowed_origins"`
	SGWUMetricsURL           string             `json:"sgwuMetricsUrl" yaml:"sgwu_metrics_url"`
	S11Listen                string             `json:"s11Listen" yaml:"s11_listen"`
	S11Advertise             string             `json:"s11Advertise" yaml:"s11_advertise"`
	AllowedMME               []string           `json:"allowedMme" yaml:"allowed_mme"`
	S5Listen                 string             `json:"s5Listen" yaml:"s5_listen"`
	S5Advertise              string             `json:"s5Advertise" yaml:"s5_advertise"`
	S5Colocated              bool               `json:"s5Colocated" yaml:"s5_colocated"`
	PGWControl               string             `json:"pgwControl" yaml:"pgw_control"`
	AllowedPGWControlPeers   []string           `json:"allowedPgwControlPeers,omitempty" yaml:"allowed_pgw_control_peers,omitempty"`
	PGWRoutes                []SGWCPGWRoute     `json:"pgwRoutes" yaml:"pgw_routes"`
	RequireExplicitPGWRoute  bool               `json:"requireExplicitPgwRoute" yaml:"require_explicit_pgw_route"`
	ModifyAccessBearers      bool               `yaml:"modify_access_bearers"`
	HSSSubscribedAPNAMBR     bool               `yaml:"hss_subscribed_apn_ambr,omitempty"`
	MMEDedicatedBearerDelete bool               `yaml:"mme_dedicated_bearer_delete"`
	PGWRestartNotification   bool               `yaml:"pgw_restart_notification"`
	SGWRelocation            bool               `json:"sgwRelocation,omitempty" yaml:"sgw_relocation,omitempty"`
	// ARPPreemptionEncoding is "3gpp" (default, TS 29.274) or "legacy" (the
	// inverted bits an older VectorCore MME used). Change it together with
	// the MME and the PGW-C.
	ARPPreemptionEncoding string `json:"arpPreemptionEncoding,omitempty" yaml:"arp_preemption_encoding,omitempty"`

	// MMEARPPreemptionEncoding overrides the default wire convention only on S11.
	MMEARPPreemptionEncoding map[string]string `json:"mmeArpPreemptionEncoding,omitempty" yaml:"mme_arp_preemption_encoding,omitempty"`

	PFCPListen                string `json:"pfcpListen" yaml:"pfcp_listen"`
	PFCPAdvertise             string `json:"pfcpAdvertise" yaml:"pfcp_advertise"`
	PFCPRemote                string `json:"pfcpRemote" yaml:"pfcp_remote"`
	PFCPEnterpriseID          uint16 `json:"pfcpEnterpriseId" yaml:"pfcp_enterprise_id"`
	MMENotificationDelay      bool   `json:"mmeNotificationDelay" yaml:"mme_notification_delay"`
	DownlinkNotificationDelay string `json:"downlinkNotificationDelay" yaml:"downlink_notification_delay"`
	UsageReportingThreshold   uint64 `json:"usageReportingThresholdBytes" yaml:"usage_reporting_threshold_bytes"`
	SGWUAccessIP              string `json:"sgwuAccessIp" yaml:"sgwu_access_ip"`
	SGWUCoreIP                string `json:"sgwuCoreIp" yaml:"sgwu_core_ip"`
	OrderedPeerRecovery       bool   `json:"orderedPeerRecovery" yaml:"ordered_peer_recovery"`
	RecoveryCounter           uint8  `json:"recoveryCounter" yaml:"recovery_counter"`
	ProcedureTimeout          string `json:"procedureTimeout" yaml:"procedure_timeout"`
	HeartbeatInterval         string `json:"heartbeatInterval" yaml:"heartbeat_interval"`
	// EchoInterval is the GTP-C Echo Request period per peer: empty for the
	// default (60s), "0s" to disable path management.
	EchoInterval       string `json:"echoInterval,omitempty" yaml:"echo_interval,omitempty"`
	RetransmitTimeout  string `json:"retransmitTimeout" yaml:"retransmit_timeout"`
	MaxRetransmits     int    `json:"maxRetransmits" yaml:"max_retransmits"`
	ReconcileWorkers   int    `json:"reconcileWorkers" yaml:"reconcile_workers"`
	SubscriberSalt     string `json:"subscriberSalt" yaml:"subscriber_salt"`
	SubscriberSaltFile string `json:"subscriberSaltFile" yaml:"subscriber_salt_file"`
	MaxSessions        int    `json:"maxSessions" yaml:"max_sessions"`
	StateFile          string `json:"stateFile" yaml:"state_file"`
	StateWALMaxBytes   int64  `json:"stateWalMaxBytes" yaml:"state_wal_max_bytes"`

	// PathFailureReleaseAfter is the maximum path failure duration of TS
	// 23.007 clause 20. Empty (the default) keeps the PDN connections of a
	// failed S11 or S5 path and only raises the path alarm; a Go duration
	// releases them once the path has been down that long and tells the peer
	// on the other side. It needs Echo path management.
	PathFailureReleaseAfter string `json:"pathFailureReleaseAfter,omitempty" yaml:"path_failure_release_after,omitempty"`
	// IndirectForwarding answers Create and Delete Indirect Data Forwarding
	// Tunnel for S1-based handover without X2 (TS 23.401 clause 5.5.1.2.2).
	// Off by default: both get cause #68. An SGW-U with
	// require_bearer_access_peer must be a release that exempts forwarding
	// tunnels from that check.
	IndirectForwarding bool `json:"indirectForwarding,omitempty" yaml:"indirect_forwarding,omitempty"`
	// ChangeNotification relays Change Notification between the MME and the
	// PGW (TS 23.401 clause 5.9.2). Off by default: cause #68.
	ChangeNotification bool `json:"changeNotification,omitempty" yaml:"change_notification,omitempty"`
	// SuspendNotification answers Suspend and Resume Notification for CS
	// fallback and SRVCC to GERAN or UTRAN (TS 23.272 clause 6.3) and stops
	// paging a suspended UE. Off by default: cause #68.
	SuspendNotification bool `json:"suspendNotification,omitempty" yaml:"suspend_notification,omitempty"`
	// TraceDirectory, when set, accepts subscriber trace from the MME (TS
	// 32.422) and writes trace records there, without subscriber identities.
	TraceDirectory string `json:"traceDirectory,omitempty" yaml:"trace_directory,omitempty"`
	// FQCSID takes part in partial failure handling with PDN connection sets
	// (TS 23.007 clause 17): FQ-CSIDs in Create Session, Delete and Update
	// PDN Connection Set. Off by default: those requests are declined.
	FQCSID bool `json:"fqCsid,omitempty" yaml:"fq_csid,omitempty"`
	// BearerResourceCommand relays UE-requested bearer resource changes to
	// the PGW and carries its triggered bearer procedure to the MME (TS
	// 23.401 clause 5.4.5). Off by default: cause #68.
	BearerResourceCommand bool `json:"bearerResourceCommand,omitempty" yaml:"bearer_resource_command,omitempty"`
	// OverloadControl honours an MME's Overload Control Information by
	// holding back Downlink Data Notifications for bearers other than QCI 1
	// to 5 (TS 29.274 clause 12.3). Off by default.
	OverloadControl bool `json:"overloadControl,omitempty" yaml:"overload_control,omitempty"`
	// RestoredStateAfter guards against booting from an old copy of the
	// durable state, such as a restored backup (TS 23.007 clause
	// 18). Empty (the default) disables it. With a Go duration of at least a
	// minute, the node records a heartbeat next to state_file while it runs;
	// a boot that finds the heartbeat older than this moves the session
	// journal aside, starts fresh and advances the advertised restart counter
	// by 100, so every peer drops its contexts. Set it longer than any
	// planned downtime.
	RestoredStateAfter string `json:"restoredStateAfter,omitempty" yaml:"restored_state_after,omitempty"`
	// ChargingIdentityKeyFile holds the AES-256 key of the identity vault
	// (STATE_FILE.identities) that keeps raw identities enabled for SGW-CDRs
	// between a PDN's start and end.
	ChargingIdentityKeyFile string `json:"chargingIdentityKeyFile,omitempty" yaml:"charging_identity_key_file,omitempty"`
	// CDR writes SGW-CDRs (TS 32.251 clause 5.1.2.2.2); see CDR. Absent, no
	// records are written.
	CDR *CDR `json:"cdr,omitempty" yaml:"cdr,omitempty"`
}

// SGWCPGWRoute selects a PGW-C for one exact APN. PGWControl remains the
// mandatory default for APNs without an explicit route.
type SGWCPGWRoute struct {
	APN     string `json:"apn" yaml:"apn"`
	Address string `json:"address" yaml:"address"`
}

// PGWCWorker identifies one PGW-U and the addresses owned by that worker.
type PGWCWorker struct {
	UEIPv6PoolPrefix string `json:"ue_ipv6_pool_prefix,omitempty" yaml:"ue_ipv6_pool_prefix"`
	PFCPListen       string `yaml:"pfcp_listen"`
	PFCPAdvertise    string `yaml:"pfcp_advertise"`
	PFCPRemote       string `yaml:"pfcp_remote"`
	PGWUUserIP       string `yaml:"pgwu_user_ip"`
	UEPoolPrefix     string `yaml:"ue_pool_prefix"`
	UEGateway        string `yaml:"ue_gateway"`
}

type PGWC struct {
	S6b                      *S6bPeer           `json:"s6b,omitempty" yaml:"s6b,omitempty"`
	HSSSubscribedAPNAMBR     bool               `yaml:"hss_subscribed_apn_ambr,omitempty"`
	PoolOwnership            *PoolOwnership     `yaml:"pool_ownership,omitempty" json:"poolOwnership,omitempty"`
	MMEDedicatedBearerDelete bool               `yaml:"mme_dedicated_bearer_delete,omitempty"`
	InterSGWEndMarkers       bool               `yaml:"inter_sgw_end_markers,omitempty"`
	GTPCPriorityDSCP         gtpv2.PriorityDSCP `json:"gtpcPriorityDscp,omitempty" yaml:"gtpc_priority_dscp,omitempty"`
	PFCPDSCP                 uint8              `json:"pfcpDscp,omitempty" yaml:"pfcp_dscp,omitempty"`
	GTPCDSCP                 uint8              `json:"gtpcDscp,omitempty" yaml:"gtpc_dscp,omitempty"`
	GTPUPathMTU              *GTPUPathMTU       `json:"gtpuPathMtu,omitempty" yaml:"gtpu_path_mtu,omitempty"`
	QCIDSCPProfile           string             `yaml:"qci_dscp_profile,omitempty" json:"qciDscpProfile,omitempty"`
	QCIDSCP                  pfcp.QCIDSCP       `yaml:"qci_dscp,omitempty" json:"qciDscp,omitempty"`
	GxDedicatedRules         *bool              `yaml:"gx_dedicated_rules,omitempty"`
	Gx                       *GxPeer            `yaml:"gx,omitempty" json:"gx,omitempty"`
	// Gy enables online charging (TS 32.299); see Gy. Absent, no PDN is
	// online charged.
	Gy *Gy `yaml:"gy,omitempty" json:"gy,omitempty"`
	// RadiusAccounting sends SGi RADIUS accounting (TS 29.061 clause 16).
	RadiusAccounting *RadiusAccounting `yaml:"radius_accounting,omitempty" json:"radiusAccounting,omitempty"`
	// ChargingIdentityKeyFile holds the AES-256 key of the identity vault
	// (STATE_FILE.identities) that keeps raw identities enabled for
	// accounting records and CDRs between a PDN's start and end.
	ChargingIdentityKeyFile string `yaml:"charging_identity_key_file,omitempty" json:"chargingIdentityKeyFile,omitempty"`
	// CDR writes PGW-CDRs (TS 32.251); see CDR.
	CDR                *CDR `yaml:"cdr,omitempty" json:"cdr,omitempty"`
	DurableChargingIDs bool `yaml:"durable_charging_ids,omitempty"`
	// ARPPreemptionEncoding is "3gpp" (default) or "legacy"; see SGWC.
	ARPPreemptionEncoding   string           `json:"arpPreemptionEncoding,omitempty" yaml:"arp_preemption_encoding,omitempty"`
	UEIPv6PoolPrefix        string           `json:"ueIPv6PoolPrefix,omitempty" yaml:"ue_ipv6_pool_prefix"`
	DNSIPv6                 []string         `json:"dnsIPv6,omitempty" yaml:"dns_ipv6"`
	PCSCFIPv6               []string         `json:"pcscfIPv6,omitempty" yaml:"pcscf_ipv6"`
	Workers                 []PGWCWorker     `yaml:"pgwu_workers"`
	ManagementListen        string           `yaml:"management_listen"`
	PolicyListen            string           `yaml:"policy_listen"`
	PolicyAuthTokenFile     string           `yaml:"policy_auth_token_file"`
	PolicyTLSCertFile       string           `yaml:"policy_tls_cert_file"`
	PolicyTLSKeyFile        string           `yaml:"policy_tls_key_file"`
	PolicyTLSClientCAFile   string           `yaml:"policy_tls_client_ca_file"`
	PolicyMaxBodyBytes      int64            `yaml:"policy_max_body_bytes"`
	PolicyMaxInFlight       int              `yaml:"policy_max_in_flight"`
	S5Listen                string           `yaml:"s5_listen"`
	S5Advertise             string           `yaml:"s5_advertise"`
	AllowedSGW              []string         `yaml:"allowed_sgw"`
	PFCPListen              string           `yaml:"pfcp_listen"`
	PFCPAdvertise           string           `yaml:"pfcp_advertise"`
	PFCPRemote              string           `yaml:"pfcp_remote"`
	PFCPEnterpriseID        uint16           `yaml:"pfcp_enterprise_id"`
	PGWUUserIP              string           `yaml:"pgwu_user_ip"`
	PGWUQCI1UserIP          string           `yaml:"pgwu_qci1_user_ip"`
	APN                     string           `yaml:"apn"`
	UEPoolPrefix            string           `yaml:"ue_pool_prefix"`
	UEGateway               string           `yaml:"ue_gateway"`
	DNSIPv4                 []string         `yaml:"dns_ipv4"`
	IPv4LinkMTU             uint16           `yaml:"ipv4_link_mtu"`
	APNAMBRUplinkBPS        uint64           `yaml:"apn_ambr_uplink_bps"`
	APNAMBRDownlinkBPS      uint64           `yaml:"apn_ambr_downlink_bps"`
	PCSCFIPv4               []string         `yaml:"pcscf_ipv4"`
	APNProfiles             []PGWCAPNProfile `yaml:"apn_profiles"`
	UsageReportingThreshold uint64           `yaml:"usage_reporting_threshold_bytes"`
	OrderedPeerRecovery     bool             `yaml:"ordered_peer_recovery"`
	RecoveryCounter         uint8            `yaml:"recovery_counter"`
	ProcedureTimeout        string           `yaml:"procedure_timeout"`
	HeartbeatInterval       string           `yaml:"heartbeat_interval"`
	// EchoInterval: see SGWC.EchoInterval.
	EchoInterval       string `json:"echo_interval,omitempty" yaml:"echo_interval,omitempty"`
	RetransmitTimeout  string `yaml:"retransmit_timeout"`
	MaxRetransmits     int    `yaml:"max_retransmits"`
	ReconcileWorkers   int    `yaml:"reconcile_workers"`
	SubscriberSalt     string `yaml:"subscriber_salt"`
	SubscriberSaltFile string `yaml:"subscriber_salt_file"`
	MaxSessions        int    `yaml:"max_sessions"`
	StateFile          string `yaml:"state_file"`
	StateWALMaxBytes   int64  `yaml:"state_wal_max_bytes"`

	// PathFailureReleaseAfter: see SGWC.PathFailureReleaseAfter. The PDN
	// connections of an SGW whose S5 path stays down this long are withdrawn
	// as after an SGW restart.
	PathFailureReleaseAfter string `json:"path_failure_release_after,omitempty" yaml:"path_failure_release_after,omitempty"`
	// SuspendNotification answers S5 Suspend and Resume Notification (TS
	// 23.272 clause 6.3). Off by default: cause #68.
	SuspendNotification bool `json:"suspend_notification,omitempty" yaml:"suspend_notification,omitempty"`
	// TraceDirectory: see SGWC.TraceDirectory.
	TraceDirectory string `json:"trace_directory,omitempty" yaml:"trace_directory,omitempty"`
	// FQCSID: see SGWC.FQCSID.
	FQCSID bool `json:"fq_csid,omitempty" yaml:"fq_csid,omitempty"`
	// BearerResourceCommand answers UE-requested bearer resources by local
	// policy for PDN connections without Gx: non-GBR dedicated bearers are
	// created and released (TS 23.401 clause 5.4.5). Off by default: #68.
	BearerResourceCommand bool `json:"bearer_resource_command,omitempty" yaml:"bearer_resource_command,omitempty"`
	// RestoredStateAfter: see SGWC.RestoredStateAfter.
	RestoredStateAfter string `json:"restored_state_after,omitempty" yaml:"restored_state_after,omitempty"`
	// PCSCFRestoration hands UEs a new P-CSCF list when a P-CSCF fails (TS
	// 23.380 clause 5.4): on a Modify Bearer Request with the PCRI flag, or
	// through the policy API's pcscf-restoration call. A UE that announced
	// P-CSCF re-selection support gets the list in an Update Bearer Request;
	// any other UE's PDN connection is released with "reactivation
	// requested". Off by default: PCRI is ignored.
	PCSCFRestoration bool `json:"pcscf_restoration,omitempty" yaml:"pcscf_restoration,omitempty"`
	// AllowedEPDG lists the ePDGs whose S2b sessions (untrusted WLAN, the
	// basis of Wi-Fi calling, TS 23.402 clause 7) this PGW-C serves on its
	// S5-C socket. Empty, S2b is off. See deploy/release/non3gpp-access.txt.
	AllowedEPDG []string `json:"allowed_epdg,omitempty" yaml:"allowed_epdg,omitempty"`
	// AllowedTWAN lists the TWANs whose S2a sessions (trusted WLAN, TS
	// 23.402 clause 16) this PGW-C serves. Empty, S2a is off.
	AllowedTWAN []string `json:"allowed_twan,omitempty" yaml:"allowed_twan,omitempty"`
}

// PGWCAPNProfile owns all address allocation and UE-facing policy for one
// exact APN. Keeping the pool in the profile prevents a lease or PCO response
// from one APN being accidentally reused by another.
type PGWCAPNProfile struct {
	InterSGWEndMarkers bool     `yaml:"inter_sgw_end_markers,omitempty"`
	GxDedicatedRules   *bool    `yaml:"gx_dedicated_rules,omitempty"`
	UEIPv6PoolPrefix   string   `json:"ueIPv6PoolPrefix,omitempty" yaml:"ue_ipv6_pool_prefix"`
	DNSIPv6            []string `json:"dnsIPv6,omitempty" yaml:"dns_ipv6"`
	PCSCFIPv6          []string `json:"pcscfIPv6,omitempty" yaml:"pcscf_ipv6"`
	APN                string   `json:"apn" yaml:"apn"`
	UEPoolPrefix       string   `json:"uePoolPrefix" yaml:"ue_pool_prefix"`
	UEGateway          string   `json:"ueGateway" yaml:"ue_gateway"`
	DNSIPv4            []string `json:"dnsIPv4" yaml:"dns_ipv4"`
	PCSCFIPv4          []string `json:"pcscfIPv4" yaml:"pcscf_ipv4"`
	IPv4LinkMTU        uint16   `json:"ipv4LinkMtu" yaml:"ipv4_link_mtu"`
	APNAMBRUplinkBPS   uint64   `json:"apnAmbrUplinkBps" yaml:"apn_ambr_uplink_bps"`
	APNAMBRDownlinkBPS uint64   `json:"apnAmbrDownlinkBps" yaml:"apn_ambr_downlink_bps"`
}

// PGWUFastPath selects the optional TCX kernel accelerator under the portable
// PGW-U. Interfaces are those carrying this PGW-U's S5-U and SGi traffic in
// its network namespace (one veth in the pilot's worker namespaces).
type PGWUFastPath struct {
	DedicatedBearers bool     `yaml:"dedicated_bearers,omitempty" json:"dedicatedBearers,omitempty"`
	Mode             string   `yaml:"mode" json:"mode"`
	Interfaces       []string `yaml:"interfaces" json:"interfaces"`
	// XDPAttach selects native (driver) or generic (skb) XDP with mode:
	// xdp. Native is the default and never falls back to generic.
	XDPAttach string `yaml:"xdp_attach,omitempty" json:"xdpAttach,omitempty"`
}

type PGWU struct {
	GTPUECN  gtpuecn.Profile `yaml:"gtpu_ecn,omitempty" json:"gtpuEcn,omitzero"`
	FastPath PGWUFastPath    `yaml:"fast_path,omitempty" json:"fastPath,omitzero"`

	InterSGWEndMarkers     bool          `json:"interSgwEndMarkers,omitempty" yaml:"inter_sgw_end_markers,omitempty"`
	PFCPDSCP               uint8         `json:"pfcpDscp,omitempty" yaml:"pfcp_dscp,omitempty"`
	GTPUPathEcho           *GTPUPathEcho `yaml:"gtpu_path_echo,omitempty"`
	GTPUPathMTU            *GTPUPathMTU  `json:"gtpuPathMtu,omitempty" yaml:"gtpu_path_mtu,omitempty"`
	ManagementListen       string        `yaml:"management_listen"`
	DebugListen            string        `yaml:"debug_listen"`
	APN                    string        `yaml:"apn"`
	PFCPListen             string        `yaml:"pfcp_listen"`
	PFCPAdvertise          string        `yaml:"pfcp_advertise"`
	PFCPEnterpriseID       uint16        `yaml:"pfcp_enterprise_id"`
	AllowedPGWC            []string      `yaml:"allowed_pgwc"`
	S5GTPUListen           string        `yaml:"s5_gtpu_listen"`
	AllowedSGWU            []string      `yaml:"allowed_sgwu"`
	TunnelName             string        `yaml:"tunnel_name"`
	QCI1S5GTPUListen       string        `yaml:"qci1_s5_gtpu_listen"`
	QCI1TunnelName         string        `yaml:"qci1_tunnel_name"`
	DatapathBackend        string        `yaml:"datapath_backend"`
	GTPUWorkers            int           `yaml:"gtpu_workers"`
	GTPUBatchSize          int           `yaml:"gtpu_batch_size"`
	Production             bool          `yaml:"production"`
	UEPoolPrefix           string        `yaml:"ue_pool_prefix"`
	UEIPv6PoolPrefix       string        `yaml:"ue_ipv6_pool_prefix"`
	UEGateway              string        `yaml:"ue_gateway"`
	UEPools                []PGWUUEPool  `yaml:"ue_pools"`
	KernelDefaultDSCP      *uint8        `yaml:"kernel_default_dscp"`
	KernelQCI1DSCP         *uint8        `yaml:"kernel_qci1_dscp"`
	KernelGTPHashSize      uint32        `yaml:"kernel_gtp_hash_size"`
	KernelGTPMTU           uint32        `yaml:"kernel_gtp_mtu"`
	KernelGTPOwnerFile     string        `yaml:"kernel_gtp_ownership_file"`
	QCI1KernelGTPOwnerFile string        `yaml:"qci1_kernel_gtp_ownership_file"`
	QCI1RouteTable         uint32        `yaml:"qci1_route_table"`
	QCI1RulePriority       uint32        `yaml:"qci1_rule_priority"`
	QCI1FirewallMark       uint32        `yaml:"qci1_firewall_mark"`
	QCI1FirewallMask       uint32        `yaml:"qci1_firewall_mask"`
	MaxPolicyFilters       int           `yaml:"max_policy_filters"`
	SocketBufferBytes      int           `yaml:"socket_buffer_bytes"`
	MaxPacketSize          int           `yaml:"max_packet_size"`
	QERBurstDuration       string        `yaml:"qer_burst_duration"`
	AssociationTimeout     string        `yaml:"association_timeout"`
	GraceWindow            string        `yaml:"association_grace_window"`
	RetransmitTimeout      string        `yaml:"retransmit_timeout"`
	MaxRetransmits         int           `yaml:"max_retransmits"`
	MaxSessions            int           `yaml:"max_sessions"`
	StateFile              string        `yaml:"state_file"`
	StateWALMaxBytes       int64         `yaml:"state_wal_max_bytes"`

	TUNTXQueueLength TUNQueueLength `yaml:"tun_tx_queue_length"`

	// AllowedEPDGU lists the ePDG S2b-U addresses whose G-PDUs this PGW-U
	// accepts, as allowed_sgwu does for SGW-Us (TS 23.402 clause 7). S2b-U
	// tunnels terminate here directly. See AccessPeers.
	AllowedEPDGU []string `json:"allowedEpdgu,omitempty" yaml:"allowed_epdgu,omitempty"`
	// AllowedTWANU lists the TWAN S2a-U addresses (trusted WLAN, TS 23.402
	// clause 16), as AllowedEPDGU does for S2b-U.
	AllowedTWANU []string `json:"allowedTwanu,omitempty" yaml:"allowed_twanu,omitempty"`
}

// PGWUUEPool declares one UE range routed through the shared PGW-U GTP
// devices. The APN label is retained for validation and operator metrics;
// PFCP and the kernel dataplane route sessions by UE address.
type PGWUUEPool struct {
	APN          string `json:"apn" yaml:"apn"`
	UEPoolPrefix string `json:"uePoolPrefix" yaml:"ue_pool_prefix"`
	UEGateway    string `json:"ueGateway" yaml:"ue_gateway"`
}

func LoadSGWU(path string) (SGWU, error) {
	var value SGWU
	if err := load(path, &value); err != nil {
		return SGWU{}, err
	}
	if err := validateSitePrefixes("site_control_prefixes", value.SiteControlPrefixes); err != nil {
		return SGWU{}, err
	}
	if err := validateSitePrefixes("site_access_prefixes", value.SiteAccessPrefixes); err != nil {
		return SGWU{}, err
	}
	if value.PFCPDSCP > 63 {
		return SGWU{}, errors.New("config: control DSCP must be in the range 0 to 63")
	}
	if value.ManagementListen == "" || value.PFCPListen == "" || value.PFCPAdvertise == "" ||
		value.AccessGTPUListen == "" || value.CoreGTPUListen == "" || len(value.AllowedSGWC) == 0 ||
		len(value.AllowedAccessPeers) == 0 || len(value.AllowedCorePeers) == 0 {
		return SGWU{}, errors.New("config: SGW-U management, PFCP, GTP-U, and allowed SGW-C fields are required")
	}
	if value.SocketBufferBytes < 0 {
		return SGWU{}, errors.New("config: SGW-U socket buffer bytes cannot be negative")
	}
	if value.GTPUWorkers != 0 && (value.GTPUWorkers < 1 || value.GTPUWorkers > 16 || value.GTPUWorkers&(value.GTPUWorkers-1) != 0) {
		return SGWU{}, errors.New("config: gtpu_workers must be 1, 2, 4, 8 or 16")
	}
	if value.GTPUBatchSize < 0 || value.GTPUBatchSize > 1024 {
		return SGWU{}, errors.New("config: SGW-U GTP-U batch size must be between 1 and 1024 when set")
	}
	if value.GTPUBatchSize == 0 {
		value.GTPUBatchSize = 64
	}
	if value.DebugListen == "" {
		value.DebugListen = "127.0.0.1:6060"
	}
	if err := requireLoopbackAddrPort(value.DebugListen, "debug_listen"); err != nil {
		return SGWU{}, err
	}
	if value.QERBurstDuration == "" {
		value.QERBurstDuration = "100ms"
	}
	qerBurst, err := Duration(value.QERBurstDuration, "qer_burst_duration")
	if err != nil {
		return SGWU{}, err
	}
	if qerBurst < time.Millisecond || qerBurst > time.Second {
		return SGWU{}, errors.New("config: SGW-U qer_burst_duration must be between 1ms and 1s")
	}
	if value.PFCPEnterpriseID == 10415 {
		return SGWU{}, errors.New("config: PFCP enterprise ID 10415 is reserved for 3GPP")
	}
	if value.SocketBufferBytes == 0 {
		value.SocketBufferBytes = 16 * 1024 * 1024
	}
	if value.ReportQueueSize < 0 {
		return SGWU{}, errors.New("config: SGW-U downlink report queue size cannot be negative")
	}
	if value.MaxSessions < 0 {
		return SGWU{}, errors.New("config: SGW-U maximum sessions cannot be negative")
	}
	if value.MaxSessions == 0 {
		value.MaxSessions = 1_000_000
	}
	// require_bearer_access_peer applies on both paths: the TCX fast path binds
	// each uplink tunnel to its bearer's eNB in the kernel rule as well.
	if value.FastPath.Mode == "" {
		value.FastPath.Mode = "off"
	}
	switch value.FastPath.Mode {
	case "off":
		if value.FastPath.AccessInterface != "" || value.FastPath.CoreInterface != "" || value.FastPath.MaxRules != 0 || len(value.FastPath.AccessNeighbours) != 0 || len(value.FastPath.CoreNeighbours) != 0 ||
			value.FastPath.RouteLookup || len(value.FastPath.AdditionalAccessInterfaces) != 0 || len(value.FastPath.AdditionalCoreInterfaces) != 0 ||
			value.FastPath.XDPAttach != "" || value.FastPath.QCI1EgressDSCP != 0 {
			return SGWU{}, errors.New("config: SGW-U fast_path fields require mode: tcx or xdp")
		}
	case "tcx", "xdp":
		if value.FastPath.QCI1EgressDSCP > 63 || (value.FastPath.QCI1EgressDSCP != 0 && value.FastPath.Mode != "tcx") {
			return SGWU{}, errors.New("config: qci1_egress_dscp requires a codepoint in 1..63 and fast_path mode tcx so voice traverses the egress qdisc")
		}
		if err := validateXDPAttach(value.FastPath.Mode, &value.FastPath.XDPAttach); err != nil {
			return SGWU{}, fmt.Errorf("config: SGW-U %w", err)
		}
		if err := validateInterfaceName(value.FastPath.AccessInterface); err != nil {
			return SGWU{}, fmt.Errorf("config: SGW-U fast_path access interface: %w", err)
		}
		if err := validateInterfaceName(value.FastPath.CoreInterface); err != nil {
			return SGWU{}, fmt.Errorf("config: SGW-U fast_path core interface: %w", err)
		}
		if value.FastPath.AccessInterface == value.FastPath.CoreInterface {
			return SGWU{}, errors.New("config: SGW-U fast_path access and core interfaces must differ")
		}
		seen := map[string]struct{}{value.FastPath.AccessInterface: {}, value.FastPath.CoreInterface: {}}
		for _, name := range append(append([]string(nil), value.FastPath.AdditionalAccessInterfaces...), value.FastPath.AdditionalCoreInterfaces...) {
			if err := validateInterfaceName(name); err != nil {
				return SGWU{}, fmt.Errorf("config: SGW-U fast_path additional interface: %w", err)
			}
			if _, dup := seen[name]; dup {
				return SGWU{}, fmt.Errorf("config: SGW-U fast_path interface %q must appear once", name)
			}
			seen[name] = struct{}{}
		}
		if value.FastPath.MaxRules == 0 {
			value.FastPath.MaxRules = 4_000_000
		}
		if value.FastPath.MaxRules < 4 || value.FastPath.MaxRules > 8_000_000 {
			return SGWU{}, errors.New("config: SGW-U fast_path max_rules must be between 4 and 8000000")
		}
		if value.FastPath.RouteLookup {
			if len(value.FastPath.AccessNeighbours) != 0 || len(value.FastPath.CoreNeighbours) != 0 {
				return SGWU{}, errors.New("config: SGW-U fast_path route_lookup replaces access_neighbours and core_neighbours")
			}
		} else {
			if err := validateFastPathNeighbours(value.FastPath.AccessNeighbours, "access"); err != nil {
				return SGWU{}, err
			}
			if err := validateFastPathNeighbours(value.FastPath.CoreNeighbours, "core"); err != nil {
				return SGWU{}, err
			}
			if err := validateFastPathPeerSet(value.FastPath.AccessNeighbours, value.AllowedAccessPeers, "access"); err != nil {
				return SGWU{}, err
			}
			if err := validateFastPathPeerSet(value.FastPath.CoreNeighbours, value.AllowedCorePeers, "core"); err != nil {
				return SGWU{}, err
			}
		}
	default:
		return SGWU{}, fmt.Errorf("config: unsupported SGW-U fast_path mode %q", value.FastPath.Mode)
	}
	if value.Scheduler != nil {
		if value.PFCPEnterpriseID == 0 && len(value.Scheduler.IMSCorePeers) == 0 {
			return SGWU{}, errors.New("config: scheduler requires dedicated IMS core peers when PFCP bearer metadata is disabled")
		}
		if err := value.Scheduler.Validate(); err != nil {
			return SGWU{}, err
		}
		if value.FastPath.Mode != "off" {
			return SGWU{}, errors.New("config: class scheduler requires portable SGW-U forwarding")
		}
	}
	if len(value.DownlinkBuffering) == 0 {
		value.DownlinkBuffering = []SGWUBufferClass{
			{QCI: 0, MaxPackets: 65_536, MaxBytes: 64 * 1024 * 1024, MaxPacketsPerBearer: 32, HoldTime: "5s"},
			{QCI: 5, MaxPackets: 16_384, MaxBytes: 16 * 1024 * 1024, MaxPacketsPerBearer: 64, HoldTime: "10s"},
		}
	}
	seenQCI := make(map[uint8]struct{}, len(value.DownlinkBuffering))
	for index, class := range value.DownlinkBuffering {
		if class.QCI == 255 {
			return SGWU{}, fmt.Errorf("config: invalid SGW-U downlink buffer QCI at index %d", index)
		}
		if _, exists := seenQCI[class.QCI]; exists {
			return SGWU{}, fmt.Errorf("config: duplicate SGW-U downlink buffer QCI %d", class.QCI)
		}
		seenQCI[class.QCI] = struct{}{}
		if class.MaxPackets <= 0 || class.MaxPackets > 1_000_000 || class.MaxBytes <= 0 || class.MaxBytes > 1<<30 || class.MaxPacketsPerBearer <= 0 || class.MaxPacketsPerBearer > class.MaxPackets {
			return SGWU{}, fmt.Errorf("config: invalid SGW-U downlink buffer limits at index %d", index)
		}
		hold, err := Duration(class.HoldTime, fmt.Sprintf("downlink_buffering[%d].hold_time", index))
		if err != nil {
			return SGWU{}, err
		}
		if hold < 50*time.Millisecond || hold > 10*time.Minute {
			return SGWU{}, fmt.Errorf("config: SGW-U downlink buffer hold time at index %d must be 50ms..10m", index)
		}
	}
	if _, exists := seenQCI[0]; !exists {
		return SGWU{}, errors.New("config: SGW-U downlink buffering requires a qci: 0 default class")
	}
	if value.ReportQueueSize == 0 {
		value.ReportQueueSize = 1024
	}
	if value.ReportSuppression == "" {
		value.ReportSuppression = "5s"
	}
	if value.ReportTimeout == "" {
		value.ReportTimeout = "5s"
	}
	if value.AssociationTimeout == "" {
		value.AssociationTimeout = "15s"
	}
	if value.GraceWindow == "" {
		value.GraceWindow = "120s"
	}
	if value.RetransmitTimeout == "" {
		value.RetransmitTimeout = "1s"
	}
	if value.MaxRetransmits == 0 {
		value.MaxRetransmits = 3
	}
	if err := requireLodestarAddrPort(value.ManagementListen, "management_listen"); err != nil {
		return SGWU{}, err
	}
	if err := validateGTPUInterface(value.AccessGTPUListen, "access_gtpu_listen", nil, value.FastPath.Mode == "off", value.SiteAccessPrefixes...); err != nil {
		return SGWU{}, err
	}
	if _, subnets, err := value.AccessPeers(); err != nil {
		return SGWU{}, err
	} else if len(subnets) != 0 && value.FastPath.Mode != "off" {
		return SGWU{}, errors.New("config: SGW-U fast_path needs exact addresses in allowed_access_peers, not subnets")
	}
	if err := validateGTPUInterface(value.CoreGTPUListen, "core_gtpu_listen", value.AllowedCorePeers, value.FastPath.Mode == "off"); err != nil {
		return SGWU{}, err
	}
	if err := validatePFCPProfile("", value.PFCPListen, value.PFCPAdvertise, "", value.AllowedSGWC, value.SiteControlPrefixes...); err != nil {
		return SGWU{}, err
	}
	for field, duration := range map[string]string{
		"downlink_report_suppression": value.ReportSuppression, "downlink_report_timeout": value.ReportTimeout,
		"association_timeout": value.AssociationTimeout, "association_grace_window": value.GraceWindow,
		"retransmit_timeout": value.RetransmitTimeout,
	} {
		if _, err := Duration(duration, field); err != nil {
			return SGWU{}, err
		}
	}
	if err := value.GTPUPathEcho.validate(value); err != nil {
		return SGWU{}, err
	}
	return value, nil
}

// validateXDPAttach checks fast_path.xdp_attach: native (the default) or
// generic, and only with mode: xdp.
func validateXDPAttach(mode string, attach *string) error {
	if mode != "xdp" {
		if *attach != "" {
			return errors.New("fast_path xdp_attach requires mode: xdp")
		}
		return nil
	}
	switch *attach {
	case "":
		*attach = "native"
	case "native", "generic":
	default:
		return fmt.Errorf("fast_path xdp_attach %q must be native or generic", *attach)
	}
	return nil
}

func validatePGWUFastPath(value *PGWU) error {
	switch value.FastPath.Mode {
	case "", "off":
		if len(value.FastPath.Interfaces) != 0 || value.FastPath.XDPAttach != "" || value.FastPath.DedicatedBearers {
			return errors.New("config: PGW-U fast_path interfaces, xdp_attach and dedicated_bearers require mode: tcx or xdp")
		}
		value.FastPath.Mode = "off"
		return nil
	case "tcx", "xdp":
		if err := validateXDPAttach(value.FastPath.Mode, &value.FastPath.XDPAttach); err != nil {
			return fmt.Errorf("config: PGW-U %w", err)
		}
	default:
		return fmt.Errorf("config: unsupported PGW-U fast_path mode %q", value.FastPath.Mode)
	}
	if value.DatapathBackend != "tun-multiqueue" && value.DatapathBackend != "userspace-development" {
		return errors.New("config: PGW-U fast_path accelerates the portable backend only")
	}
	// TS 29.281 clause 7.3.2: an End Marker must be the last packet on the
	// old path. The portable sender orders it behind its own queued packets
	// but cannot order it behind packets the kernel is forwarding.
	if value.InterSGWEndMarkers {
		return errors.New("config: PGW-U fast_path cannot order inter-SGW End Markers; disable inter_sgw_end_markers")
	}
	if s5, err := AddrPort(value.S5GTPUListen, "s5_gtpu_listen"); err != nil || !s5.Addr().Unmap().Is4() {
		return errors.New("config: PGW-U fast_path requires an IPv4 s5_gtpu_listen")
	}
	if len(value.FastPath.Interfaces) == 0 || len(value.FastPath.Interfaces) > 8 {
		return errors.New("config: PGW-U fast_path needs 1..8 interfaces")
	}
	seen := make(map[string]struct{}, len(value.FastPath.Interfaces))
	for _, name := range value.FastPath.Interfaces {
		if err := validateInterfaceName(name); err != nil {
			return fmt.Errorf("config: PGW-U fast_path interface: %w", err)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("config: PGW-U fast_path interface %q is listed twice", name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

func validateInterfaceName(value string) error {
	if value == "" || len(value) > 15 || strings.ContainsAny(value, "/\x00 \t\r\n") {
		return errors.New("interface name must be 1..15 characters without path or whitespace characters")
	}
	return nil
}

func validateFastPathNeighbours(values []SGWUFastPathNeighbour, side string) error {
	if len(values) == 0 {
		return fmt.Errorf("config: SGW-U fast_path %s_neighbours cannot be empty", side)
	}
	seen := make(map[netip.Addr]struct{}, len(values))
	for index, value := range values {
		ip, err := netip.ParseAddr(value.IP)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return fmt.Errorf("config: invalid SGW-U fast_path %s neighbour IP at index %d", side, index)
		}
		ip = ip.Unmap()
		if _, exists := seen[ip]; exists {
			return fmt.Errorf("config: duplicate SGW-U fast_path %s neighbour %s", side, ip)
		}
		seen[ip] = struct{}{}
		mac, err := net.ParseMAC(value.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || isZeroMAC(mac) {
			return fmt.Errorf("config: invalid SGW-U fast_path %s neighbour MAC at index %d", side, index)
		}
	}
	return nil
}

func validateFastPathPeerSet(neighbours []SGWUFastPathNeighbour, allowed []string, side string) error {
	if len(neighbours) != len(allowed) {
		return fmt.Errorf("config: SGW-U fast_path %s neighbours must exactly match allowed peers", side)
	}
	wanted := make(map[netip.Addr]struct{}, len(allowed))
	for index, value := range allowed {
		ip, err := netip.ParseAddr(value)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("config: invalid SGW-U allowed %s peer at index %d", side, index)
		}
		wanted[ip.Unmap()] = struct{}{}
	}
	for _, value := range neighbours {
		ip, _ := netip.ParseAddr(value.IP)
		if _, exists := wanted[ip.Unmap()]; !exists {
			return fmt.Errorf("config: SGW-U fast_path %s neighbour %s is not an allowed peer", side, value.IP)
		}
	}
	return nil
}

func isZeroMAC(value net.HardwareAddr) bool {
	for _, current := range value {
		if current != 0 {
			return false
		}
	}
	return true
}

func LoadSGWC(path string) (SGWC, error) {
	value, err := loadSGWC(path)
	if err == nil {
		err = validateSGWCUserPlanes(value)
	}
	if err != nil {
		return SGWC{}, err
	}
	return value, nil
}

func loadSGWC(path string) (SGWC, error) {
	var value SGWC
	if err := load(path, &value); err != nil {
		return SGWC{}, err
	}
	if err := validateSitePrefixes("site_control_prefixes", value.SiteControlPrefixes); err != nil {
		return SGWC{}, err
	}
	if err := validateSitePrefixes("site_access_prefixes", value.SiteAccessPrefixes); err != nil {
		return SGWC{}, err
	}
	if value.HSSSubscribedAPNAMBR && value.StateFile == "" {
		return SGWC{}, errors.New("hss_subscribed_apn_ambr requires state_file")
	}
	if value.MMEDedicatedBearerDelete && value.StateFile == "" {
		return SGWC{}, errors.New("mme_dedicated_bearer_delete requires state_file")
	}
	if value.CDR != nil {
		if err := value.CDR.Validate(); err != nil {
			return SGWC{}, err
		}
		if value.StateFile == "" {
			return SGWC{}, errors.New("config: cdr requires durable SGW session state")
		}
		if value.CDR.NeedsIdentities() && value.ChargingIdentityKeyFile == "" {
			return SGWC{}, errors.New("config: cdr identity fields require charging_identity_key_file")
		}
	}
	if value.ChargingIdentityKeyFile != "" && (!filepath.IsAbs(value.ChargingIdentityKeyFile) || value.StateFile == "") {
		return SGWC{}, errors.New("config: charging_identity_key_file must be absolute and needs state_file")
	}
	if value.PGWRestartNotification {
		listen, err := netip.ParseAddrPort(value.S11Listen)
		advertise, adErr := netip.ParseAddr(value.S11Advertise)
		if err != nil || adErr != nil || listen.Port() != 2123 || listen.Addr().Unmap() != advertise.Unmap() {
			return SGWC{}, errors.New("config: pgw_restart_notification requires a fixed advertised S11 bind on port 2123")
		}
	}
	if value.PGWRestartNotification && (value.StateFile == "" || !value.OrderedPeerRecovery) {
		return SGWC{}, errors.New("config: pgw_restart_notification requires state_file and ordered_peer_recovery")
	}
	if value.PFCPDSCP > 63 || value.GTPCDSCP > 63 {
		return SGWC{}, errors.New("config: control DSCP must be in the range 0 to 63")
	}
	if err := value.GTPCPriorityDSCP.Validate(); err != nil {
		return SGWC{}, err
	}
	if err := applyQCIDSCPProfile(value.QCIDSCPProfile, &value.QCIDSCP); err != nil {
		return SGWC{}, err
	}
	if err := validateARPEncoding(value.ARPPreemptionEncoding); err != nil {
		return SGWC{}, err
	}
	if _, err := value.InvertedMMEARPPeers(); err != nil {
		return SGWC{}, err
	}
	if value.DrainInventoryListen != "" {
		if err := requireLoopbackAddrPort(value.DrainInventoryListen, "drain_inventory_listen"); err != nil {
			return SGWC{}, err
		}
		if len(value.AllowedMME) != 1 || value.StateFile == "" {
			return SGWC{}, errors.New("config: drain inventory requires a durable SGW and exactly one MME owner")
		}
	}
	if value.ManagementListen == "" || value.SGWUMetricsURL == "" || value.S11Listen == "" || value.S11Advertise == "" ||
		value.S5Listen == "" || value.S5Advertise == "" || value.PGWControl == "" || value.PFCPListen == "" ||
		value.PFCPAdvertise == "" || value.PFCPRemote == "" || value.SGWUAccessIP == "" || value.SGWUCoreIP == "" ||
		len(value.AllowedMME) == 0 || (value.SubscriberSalt == "" && value.SubscriberSaltFile == "") {
		return SGWC{}, errors.New("config: SGW-C management, S11, S5, PFCP, SGW-U, MME, metrics, and subscriber salt fields are required")
	}
	if value.SubscriberSalt == "" {
		contents, err := os.ReadFile(value.SubscriberSaltFile)
		if err != nil {
			return SGWC{}, fmt.Errorf("config: read subscriber salt file: %w", err)
		}
		value.SubscriberSalt = strings.TrimSpace(string(contents))
	}
	if len(value.SubscriberSalt) < 16 {
		return SGWC{}, errors.New("config: subscriber salt must contain at least 16 characters")
	}
	if value.MaxSessions < 0 {
		return SGWC{}, errors.New("config: SGW-C maximum sessions cannot be negative")
	}
	if value.MaxSessions == 0 {
		value.MaxSessions = 1_000_000
	}
	if value.PFCPEnterpriseID == 10415 {
		return SGWC{}, errors.New("config: PFCP enterprise ID 10415 is reserved for 3GPP")
	}
	if value.DownlinkNotificationDelay == "" {
		value.DownlinkNotificationDelay = "0s"
	}
	if value.UsageReportingThreshold == 0 {
		value.UsageReportingThreshold = 1 << 30
	}
	delay, err := NonNegativeDuration(value.DownlinkNotificationDelay, "downlink_notification_delay")
	if err != nil {
		return SGWC{}, err
	}
	if value.MMENotificationDelay && delay != 0 {
		return SGWC{}, errors.New("config: mme_notification_delay requires zero static downlink_notification_delay")
	}
	if delay < 0 || delay > 12_750*time.Millisecond || delay%(50*time.Millisecond) != 0 {
		return SGWC{}, errors.New("config: downlink_notification_delay must be 0..12750ms in 50ms units")
	}
	if err := normalizeControlState(&value.StateFile, &value.StateWALMaxBytes); err != nil {
		return SGWC{}, err
	}
	if value.ProcedureTimeout == "" {
		value.ProcedureTimeout = "5s"
	}
	if value.HeartbeatInterval == "" {
		value.HeartbeatInterval = "5s"
	}
	if value.RetransmitTimeout == "" {
		value.RetransmitTimeout = "1s"
	}
	if value.MaxRetransmits == 0 {
		value.MaxRetransmits = 3
	}
	if err := normalizeReconcileWorkers(&value.ReconcileWorkers); err != nil {
		return SGWC{}, err
	}
	if err := requireLodestarAddrPort(value.ManagementListen, "management_listen"); err != nil {
		return SGWC{}, err
	}
	if err := validateGTPCInterface(value.S11Listen, value.S11Advertise, value.AllowedMME, "s11", false, value.SiteControlPrefixes...); err != nil {
		return SGWC{}, err
	}
	if err := validatePFCPProfile("", value.PFCPListen, value.PFCPAdvertise, value.PFCPRemote, nil, value.SiteControlPrefixes...); err != nil {
		return SGWC{}, err
	}
	s5Local, err := AddrPort(value.S5Listen, "s5_listen")
	if err != nil {
		return SGWC{}, err
	}
	validateS5 := func(raw, field string) error {
		ap, err := AddrPort(raw, field)
		if err != nil {
			return err
		}
		if ap.Port() == 0 {
			return fmt.Errorf("config: %s requires a non-zero port", field)
		}
		return validateGTPCAddress(s5Local.Addr(), ap.Addr(), field, false)
	}
	if value.S5Colocated {
		validateS5 = func(endpoint, field string) error {
			addr, err := AddrPort(endpoint, field)
			if err != nil {
				return err
			}
			if !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
				return fmt.Errorf("config: colocated %s requires an IPv4 loopback address and non-zero port", field)
			}
			return nil
		}
	}
	for field, endpoint := range map[string]string{"s5_listen": value.S5Listen, "pgw_control": value.PGWControl} {
		if err := validateS5(endpoint, field); err != nil {
			return SGWC{}, err
		}
	}
	if err := validateS5(net.JoinHostPort(value.S5Advertise, "2123"), "s5_advertise"); err != nil {
		return SGWC{}, err
	}
	seenAPNs := make(map[string]struct{}, len(value.PGWRoutes))
	if value.RequireExplicitPGWRoute && len(value.PGWRoutes) == 0 {
		return SGWC{}, errors.New("config: require_explicit_pgw_route needs at least one pgw_routes entry")
	}
	for index := range value.PGWRoutes {
		route := &value.PGWRoutes[index]
		normalizedAPN, err := normalizeAPNRoute(route.APN)
		if err != nil {
			return SGWC{}, fmt.Errorf("config: pgw_routes[%d].apn: %w", index, err)
		}
		if _, duplicate := seenAPNs[normalizedAPN]; duplicate {
			return SGWC{}, fmt.Errorf("config: pgw_routes[%d].apn duplicates %q", index, normalizedAPN)
		}
		field := fmt.Sprintf("pgw_routes[%d].address", index)
		if err := validateS5(route.Address, field); err != nil {
			return SGWC{}, err
		}
		address, _ := AddrPort(route.Address, field)
		route.APN = normalizedAPN
		route.Address = address.String()
		seenAPNs[normalizedAPN] = struct{}{}
	}
	for i, endpoint := range value.AllowedPGWControlPeers {
		if err := validateS5(endpoint, fmt.Sprintf("allowed_pgw_control_peers[%d]", i)); err != nil {
			return SGWC{}, err
		}
	}
	if _, err := value.PGWControlPeers(); err != nil {
		return SGWC{}, err
	}
	if err := requireGTPUAddress(value.SGWUAccessIP, "sgwu_access_ip", value.SiteAccessPrefixes...); err != nil {
		return SGWC{}, err
	}
	if err := requireGTPUAddress(value.SGWUCoreIP, "sgwu_core_ip"); err != nil {
		return SGWC{}, err
	}
	if err := requireLodestarURL(value.SGWUMetricsURL, "sgwu_metrics_url"); err != nil {
		return SGWC{}, err
	}
	for field, duration := range map[string]string{
		"procedure_timeout": value.ProcedureTimeout, "heartbeat_interval": value.HeartbeatInterval,
		"retransmit_timeout": value.RetransmitTimeout,
	} {
		if _, err := Duration(duration, field); err != nil {
			return SGWC{}, err
		}
	}
	if _, err := EchoInterval(value.EchoInterval); err != nil {
		return SGWC{}, err
	}
	if _, err := PathFailureReleaseAfter(value.PathFailureReleaseAfter, value.EchoInterval); err != nil {
		return SGWC{}, err
	}
	if _, err := RestoredStateAfter(value.RestoredStateAfter, value.StateFile); err != nil {
		return SGWC{}, err
	}
	return value, nil
}

func normalizeAPNRoute(value string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if len(normalized) == 0 || len(normalized) > 100 {
		return "", errors.New("APN must contain between 1 and 100 ASCII characters")
	}
	for _, label := range strings.Split(normalized, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("APN labels must contain between 1 and 63 characters")
		}
		for index := 0; index < len(label); index++ {
			current := label[index]
			alphaNumeric := current >= 'a' && current <= 'z' || current >= '0' && current <= '9'
			if !alphaNumeric && (current != '-' || index == 0 || index == len(label)-1) {
				return "", errors.New("APN labels may contain only letters, digits, and interior hyphens")
			}
		}
	}
	return normalized, nil
}

func normalizePGWCAPNProfiles(value *PGWC) error {
	legacyConfigured := value.InterSGWEndMarkers || value.GxDedicatedRules != nil || value.UEIPv6PoolPrefix != "" || len(value.DNSIPv6) != 0 || len(value.PCSCFIPv6) != 0 || value.APN != "" || value.UEPoolPrefix != "" || value.UEGateway != "" ||
		len(value.DNSIPv4) != 0 || len(value.PCSCFIPv4) != 0 || value.IPv4LinkMTU != 0 ||
		value.APNAMBRUplinkBPS != 0 || value.APNAMBRDownlinkBPS != 0
	if len(value.APNProfiles) != 0 && legacyConfigured {
		return errors.New("config: apn_profiles cannot be combined with legacy top-level APN, pool, PCO, or APN-AMBR fields")
	}
	if len(value.APNProfiles) == 0 {
		if value.APN == "" || (value.UEPoolPrefix == "" && value.UEIPv6PoolPrefix == "") ||
			value.APNAMBRUplinkBPS == 0 || value.APNAMBRDownlinkBPS == 0 {
			return errors.New("config: PGW-C requires apn_profiles or one legacy APN, pool, two DNS servers, and APN-AMBR profile")
		}
		value.APNProfiles = []PGWCAPNProfile{{
			InterSGWEndMarkers: value.InterSGWEndMarkers,
			APN:                value.APN, GxDedicatedRules: value.GxDedicatedRules, UEIPv6PoolPrefix: value.UEIPv6PoolPrefix, DNSIPv6: value.DNSIPv6, PCSCFIPv6: value.PCSCFIPv6, UEPoolPrefix: value.UEPoolPrefix, UEGateway: value.UEGateway,
			DNSIPv4: append([]string(nil), value.DNSIPv4...), PCSCFIPv4: append([]string(nil), value.PCSCFIPv4...),
			IPv4LinkMTU: value.IPv4LinkMTU, APNAMBRUplinkBPS: value.APNAMBRUplinkBPS,
			APNAMBRDownlinkBPS: value.APNAMBRDownlinkBPS,
		}}
	}
	seen := make(map[string]struct{}, len(value.APNProfiles))
	prefixes := make([]netip.Prefix, 0, len(value.APNProfiles))
	const maxAMBRBPS = uint64(^uint32(0)) * 1000
	for index := range value.APNProfiles {
		profile := &value.APNProfiles[index]
		apn, err := normalizeAPNRoute(profile.APN)
		if err != nil {
			return fmt.Errorf("config: apn_profiles[%d].apn: %w", index, err)
		}
		if _, exists := seen[apn]; exists {
			return fmt.Errorf("config: apn_profiles[%d] duplicates APN %q", index, apn)
		}
		seen[apn] = struct{}{}
		profile.APN = apn
		if profile.UEPoolPrefix != "" && len(profile.DNSIPv4) != 2 {
			return fmt.Errorf("config: apn_profiles[%d].dns_ipv4 requires exactly two IPv4 DNS servers", index)
		}
		if len(profile.PCSCFIPv4) > gtpv2.MaxPCSCFAddresses {
			return fmt.Errorf("config: apn_profiles[%d] supports at most %d IPv4 P-CSCF addresses", index, gtpv2.MaxPCSCFAddresses)
		}
		mtu, err := value.GTPUPathMTU.innerMTU(uint32(profile.IPv4LinkMTU), 1500)
		if err != nil {
			return fmt.Errorf("config: apn_profiles[%d].ipv4_link_mtu: %w", index, err)
		}
		profile.IPv4LinkMTU = uint16(mtu)
		for _, rate := range []struct {
			field string
			bps   uint64
		}{{"apn_ambr_uplink_bps", profile.APNAMBRUplinkBPS}, {"apn_ambr_downlink_bps", profile.APNAMBRDownlinkBPS}} {
			if rate.bps == 0 || rate.bps%1000 != 0 || rate.bps > maxAMBRBPS {
				return fmt.Errorf("config: apn_profiles[%d].%s: APN-AMBR must be non-zero whole kilobits per second expressed in bits per second", index, rate.field)
			}
		}
		if profile.UEPoolPrefix == "" && (profile.UEIPv6PoolPrefix == "" || profile.UEGateway != "" || len(profile.DNSIPv4) > 0 || len(profile.PCSCFIPv4) > 0) {
			return fmt.Errorf("config: APN %s requires a family-matched pool and PCO settings", apn)
		}
		if profile.UEPoolPrefix != "" {
			prefix, err := Prefix(profile.UEPoolPrefix, fmt.Sprintf("apn_profiles[%d].ue_pool_prefix", index))
			if err != nil {
				return err
			}
			if !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 30 || !netip.MustParsePrefix("10.0.0.0/8").Contains(prefix.Addr()) {
				return fmt.Errorf("config: apn_profiles[%d].ue_pool_prefix must be an IPv4 /8../30 inside 10.0.0.0/8 addressing", index)
			}
			gateway, err := Addr(profile.UEGateway, fmt.Sprintf("apn_profiles[%d].ue_gateway", index))
			if err != nil {
				return err
			}
			if !prefix.Contains(gateway) {
				return fmt.Errorf("config: apn_profiles[%d].ue_gateway must be inside its UE pool", index)
			}
			for otherIndex, other := range prefixes {
				if prefix.Contains(other.Addr()) || other.Contains(prefix.Addr()) {
					return fmt.Errorf("config: apn_profiles[%d].ue_pool_prefix overlaps profile %d", index, otherIndex)
				}
			}
			profile.UEPoolPrefix = prefix.String()
			profile.UEGateway = gateway.String()
			prefixes = append(prefixes, prefix)
		}
		if err := pgwcIPv6Profile(profile, prefixes); err != nil {
			return fmt.Errorf("config: APN %s: %w", apn, err)
		}
		if profile.UEIPv6PoolPrefix != "" {
			prefixes = append(prefixes, netip.MustParsePrefix(profile.UEIPv6PoolPrefix))
		}
		for _, value := range profile.DNSIPv4 {
			addr, err := netip.ParseAddr(value)
			if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
				return fmt.Errorf("config: apn_profiles[%d].dns_ipv4 requires a unicast IPv4 DNS endpoint, got %q", index, value)
			}
		}
		if err := requireLodestarAddresses(profile.PCSCFIPv4, fmt.Sprintf("apn_profiles[%d].pcscf_ipv4", index)); err != nil {
			return err
		}
	}
	if legacyConfigured {
		profile := value.APNProfiles[0]
		value.APN, value.UEPoolPrefix, value.UEGateway = profile.APN, profile.UEPoolPrefix, profile.UEGateway
		value.DNSIPv4, value.PCSCFIPv4 = append([]string(nil), profile.DNSIPv4...), append([]string(nil), profile.PCSCFIPv4...)
		value.IPv4LinkMTU = profile.IPv4LinkMTU
	}
	return nil
}

// normalizePGWCWorkers keeps one APN policy while partitioning its IPv4 pool
// across PGW-Us. Single-peer configurations retain their existing semantics.
func normalizePGWCWorkers(value *PGWC) error {
	if value.Workers == nil {
		return nil
	}
	if len(value.Workers) == 0 || value.APN == "" || len(value.APNProfiles) != 0 {
		return errors.New("config: pgwu_workers requires at least one worker and one top-level APN")
	}
	if value.PFCPListen != "" || value.PFCPAdvertise != "" || value.PFCPRemote != "" ||
		value.PGWUUserIP != "" || value.PGWUQCI1UserIP != "" || value.UEIPv6PoolPrefix != "" || value.UEPoolPrefix != "" || value.UEGateway != "" {
		return errors.New("config: pgwu_workers cannot be combined with single-worker PFCP, GTP-U or UE-pool fields")
	}

	endpoints := make(map[netip.AddrPort]string)
	nodes := make(map[netip.Addr]int)
	userIPs := make(map[netip.Addr]int)
	pools := make([]netip.Prefix, 0, len(value.Workers))
	for i := range value.Workers {
		w := &value.Workers[i]
		field := fmt.Sprintf("pgwu_workers[%d]", i)
		if err := validatePFCPProfile(field+".", w.PFCPListen, w.PFCPAdvertise, w.PFCPRemote, nil); err != nil {
			return err
		}
		for _, endpoint := range []struct{ name, address string }{
			{"pfcp_listen", w.PFCPListen}, {"pfcp_remote", w.PFCPRemote},
		} {
			label := field + "." + endpoint.name
			addr := netip.MustParseAddrPort(endpoint.address)
			if previous, ok := endpoints[addr]; ok {
				return fmt.Errorf("config: %s duplicates %s", label, previous)
			}
			endpoints[addr] = label
		}
		node := netip.MustParseAddr(w.PFCPAdvertise)
		if previous, ok := nodes[node]; ok {
			return fmt.Errorf("config: %s.pfcp_advertise duplicates worker %d", field, previous)
		}
		nodes[node] = i
		if err := requireGTPUAddress(w.PGWUUserIP, field+".pgwu_user_ip"); err != nil {
			return err
		}
		userIP := netip.MustParseAddr(w.PGWUUserIP)
		if i > 0 && userIP.BitLen() != netip.MustParseAddr(value.Workers[0].PGWUUserIP).BitLen() {
			return fmt.Errorf("config: %s.pgwu_user_ip must match the S5-U family of the first worker", field)
		}
		if previous, ok := userIPs[userIP]; ok {
			return fmt.Errorf("config: %s.pgwu_user_ip duplicates worker %d", field, previous)
		}
		userIPs[userIP] = i
		if (w.UEPoolPrefix == "") != (value.Workers[0].UEPoolPrefix == "") || (w.UEIPv6PoolPrefix == "") != (value.Workers[0].UEIPv6PoolPrefix == "") {
			return fmt.Errorf("config: %s provides different PDN families from first worker", field)
		}
		if w.UEPoolPrefix == "" && (w.UEIPv6PoolPrefix == "" || w.UEGateway != "") {
			return fmt.Errorf("config: %s requires a family-matched UE pool", field)
		}
		if w.UEIPv6PoolPrefix != "" {
			p, err := validatePGWCIPv6Pool(w.UEIPv6PoolPrefix, pools)
			if err != nil {
				return fmt.Errorf("config: %s: %w", field, err)
			}
			pools = append(pools, p)
		}
		if w.UEPoolPrefix != "" {
			prefix, err := Prefix(w.UEPoolPrefix, field+".ue_pool_prefix")
			if err != nil {
				return err
			}
			if !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 30 || !netip.MustParsePrefix("10.0.0.0/8").Contains(prefix.Addr()) {
				return fmt.Errorf("config: %s.ue_pool_prefix requires a /8 through /30 in 10.0.0.0/8", field)
			}
			gateway, err := Addr(w.UEGateway, field+".ue_gateway")
			if err != nil {
				return err
			}
			if !prefix.Contains(gateway) || gateway == prefix.Addr() || !prefix.Contains(gateway.Next()) {
				return fmt.Errorf("config: %s.ue_gateway requires a usable address in the worker pool", field)
			}
			for j, existing := range pools {
				if prefix.Overlaps(existing) {
					return fmt.Errorf("config: %s.ue_pool_prefix overlaps worker %d", field, j)
				}
			}
			pools = append(pools, prefix)
			w.UEPoolPrefix = prefix.String()
		}
	}
	first := value.Workers[0]
	value.UEIPv6PoolPrefix = first.UEIPv6PoolPrefix
	value.PFCPListen, value.PFCPAdvertise, value.PFCPRemote = first.PFCPListen, first.PFCPAdvertise, first.PFCPRemote
	value.PGWUUserIP, value.UEPoolPrefix, value.UEGateway = first.PGWUUserIP, first.UEPoolPrefix, first.UEGateway
	return nil
}

func LoadPGWC(path string) (PGWC, error) {
	return loadPGWC(path, nil)
}

func loadPGWC(path string, fleet *map[netip.Prefix]poolAssignment) (PGWC, error) {
	var value PGWC
	if err := loadYAML(path, &value); err != nil {
		return PGWC{}, err
	}
	if value.PFCPDSCP > 63 || value.GTPCDSCP > 63 {
		return PGWC{}, errors.New("config: control DSCP must be in the range 0 to 63")
	}
	if err := value.GTPCPriorityDSCP.Validate(); err != nil {
		return PGWC{}, err
	}
	if err := applyQCIDSCPProfile(value.QCIDSCPProfile, &value.QCIDSCP); err != nil {
		return PGWC{}, err
	}
	if err := validateARPEncoding(value.ARPPreemptionEncoding); err != nil {
		return PGWC{}, err
	}
	if value.S6b != nil {
		if err := value.S6b.Validate(); err != nil {
			return PGWC{}, err
		}
		if value.StateFile == "" {
			return PGWC{}, errors.New("config: S6b needs a durable state_file")
		}
	}
	if value.Gx != nil {
		if err := value.Gx.Validate(); err != nil {
			return PGWC{}, err
		}
		if value.StateFile == "" {
			return PGWC{}, errors.New("config: Gx requires durable PGW session state")
		}
	}
	if err := normalizePGWCWorkers(&value); err != nil {
		return PGWC{}, err
	}
	if value.ManagementListen == "" || value.S5Listen == "" || value.S5Advertise == "" || len(value.AllowedSGW) == 0 ||
		value.PFCPListen == "" || value.PFCPAdvertise == "" || value.PFCPRemote == "" || value.PGWUUserIP == "" ||
		(value.SubscriberSalt == "" && value.SubscriberSaltFile == "") {
		return PGWC{}, errors.New("config: PGW-C management, S5, PFCP, PGW-U, and subscriber salt fields are required")
	}
	if err := loadSubscriberSalt(&value.SubscriberSalt, value.SubscriberSaltFile); err != nil {
		return PGWC{}, err
	}
	if value.MaxSessions < 0 {
		return PGWC{}, errors.New("config: PGW-C maximum sessions cannot be negative")
	}
	if value.PFCPEnterpriseID == 10415 {
		return PGWC{}, errors.New("config: PFCP enterprise ID 10415 is reserved for 3GPP")
	}
	if value.MaxSessions == 0 {
		value.MaxSessions = 1_000_000
	}
	if err := normalizeControlState(&value.StateFile, &value.StateWALMaxBytes); err != nil {
		return PGWC{}, err
	}
	if (value.InterSGWEndMarkers || slices.ContainsFunc(value.APNProfiles, func(p PGWCAPNProfile) bool { return p.InterSGWEndMarkers })) && value.StateFile == "" {
		return PGWC{}, errors.New("config: inter_sgw_end_markers requires a PGW-C state_file")
	}
	if value.HSSSubscribedAPNAMBR && (value.StateFile == "" || value.Gx != nil && !value.Gx.UpdateAPNAMBR) {
		return PGWC{}, errors.New("config: hss_subscribed_apn_ambr requires a PGW-C state_file and update_apn_ambr when Gx is configured")
	}
	if value.Gx != nil && value.Gx.ReportBearerLoss && !value.MMEDedicatedBearerDelete {
		return PGWC{}, errors.New("config: Gx report_bearer_loss requires mme_dedicated_bearer_delete")
	}
	if value.MMEDedicatedBearerDelete && value.StateFile == "" {
		return PGWC{}, errors.New("config: mme_dedicated_bearer_delete requires a PGW-C state_file")
	}
	if value.DurableChargingIDs && value.StateFile == "" {
		return PGWC{}, errors.New("config: durable_charging_ids requires a PGW-C state_file")
	}
	if value.ProcedureTimeout == "" {
		value.ProcedureTimeout = "5s"
	}
	if value.HeartbeatInterval == "" {
		value.HeartbeatInterval = "5s"
	}
	if value.RetransmitTimeout == "" {
		value.RetransmitTimeout = "1s"
	}
	if value.MaxRetransmits == 0 {
		value.MaxRetransmits = 3
	}
	if err := normalizeReconcileWorkers(&value.ReconcileWorkers); err != nil {
		return PGWC{}, err
	}
	if value.UsageReportingThreshold == 0 {
		value.UsageReportingThreshold = 1 << 30
	}
	if err := normalizePGWCAPNProfiles(&value); err != nil {
		return PGWC{}, err
	}
	if value.PoolOwnership != nil {
		if err := value.validatePoolOwnership(path, fleet); err != nil {
			return PGWC{}, err
		}
	}
	if value.Gx != nil {
		for apn := range value.Gx.PredefinedDefaultRules {
			found := false
			for _, profile := range value.APNProfiles {
				if profile.APN == apn {
					found = true
					break
				}
			}
			if !found {
				return PGWC{}, fmt.Errorf("config: predefined default rule references unserved APN %q", apn)
			}
		}
	}
	if value.Gy != nil {
		if err := value.Gy.Validate(); err != nil {
			return PGWC{}, err
		}
		if value.StateFile == "" {
			return PGWC{}, errors.New("config: Gy requires durable PGW session state")
		}
		for apn := range value.Gy.APNs {
			if !slices.ContainsFunc(value.APNProfiles, func(p PGWCAPNProfile) bool { return p.APN == apn }) {
				return PGWC{}, fmt.Errorf("config: Gy charges unserved APN %q", apn)
			}
		}
	}
	if value.RadiusAccounting != nil {
		if err := value.RadiusAccounting.Validate(); err != nil {
			return PGWC{}, err
		}
		// The collector form, like the client it comes from, runs without
		// durable state; the servers form journals its records.
		if value.StateFile == "" && !value.RadiusAccounting.SessionOnly() {
			return PGWC{}, errors.New("config: radius_accounting servers require durable PGW session state")
		}
		if value.RadiusAccounting.NeedsIdentities() && value.ChargingIdentityKeyFile == "" {
			return PGWC{}, errors.New("config: radius_accounting identity attributes require charging_identity_key_file")
		}
		for _, apn := range value.RadiusAccounting.APNs {
			if !slices.ContainsFunc(value.APNProfiles, func(p PGWCAPNProfile) bool { return p.APN == apn }) {
				return PGWC{}, fmt.Errorf("config: radius_accounting names unserved APN %q", apn)
			}
		}
	}
	if value.CDR != nil {
		if err := value.CDR.Validate(); err != nil {
			return PGWC{}, err
		}
		if value.StateFile == "" {
			return PGWC{}, errors.New("config: cdr requires durable PGW session state")
		}
		if value.CDR.NeedsIdentities() && value.ChargingIdentityKeyFile == "" {
			return PGWC{}, errors.New("config: cdr identity fields require charging_identity_key_file")
		}
	}
	if value.ChargingIdentityKeyFile != "" && (!filepath.IsAbs(value.ChargingIdentityKeyFile) || value.StateFile == "") {
		return PGWC{}, errors.New("config: charging_identity_key_file must be absolute and needs state_file")
	}
	if err := normalizePGWCPolicy(&value); err != nil {
		return PGWC{}, err
	}
	if err := validatePGWCS5(value); err != nil {
		return PGWC{}, err
	}
	if err := validatePGWCAccessPeers(value); err != nil {
		return PGWC{}, err
	}
	if err := validatePFCPProfile("", value.PFCPListen, value.PFCPAdvertise, value.PFCPRemote, nil); err != nil {
		return PGWC{}, err
	}
	if err := requireGTPUAddress(value.PGWUUserIP, "pgwu_user_ip"); err != nil {
		return PGWC{}, err
	}
	if value.PGWUQCI1UserIP != "" {
		if err := requireGTPUAddress(value.PGWUQCI1UserIP, "pgwu_qci1_user_ip"); err != nil {
			return PGWC{}, err
		}
		defaultUser, _ := Addr(value.PGWUUserIP, "pgwu_user_ip")
		qci1User, _ := Addr(value.PGWUQCI1UserIP, "pgwu_qci1_user_ip")
		if defaultUser == qci1User || defaultUser.BitLen() != qci1User.BitLen() {
			return PGWC{}, errors.New("config: pgwu_qci1_user_ip must be distinct and in the same family as pgwu_user_ip")
		}
	}
	if err := requireLodestarAddrPort(value.ManagementListen, "management_listen"); err != nil {
		return PGWC{}, err
	}
	for field, duration := range map[string]string{
		"procedure_timeout": value.ProcedureTimeout, "heartbeat_interval": value.HeartbeatInterval,
		"retransmit_timeout": value.RetransmitTimeout,
	} {
		if _, err := Duration(duration, field); err != nil {
			return PGWC{}, err
		}
	}
	if _, err := EchoInterval(value.EchoInterval); err != nil {
		return PGWC{}, err
	}
	if _, err := PathFailureReleaseAfter(value.PathFailureReleaseAfter, value.EchoInterval); err != nil {
		return PGWC{}, err
	}
	if _, err := RestoredStateAfter(value.RestoredStateAfter, value.StateFile); err != nil {
		return PGWC{}, err
	}
	return value, nil
}

// Co-located S5 control peers can communicate over loopback without exposing
// a listener on a routed interface. Preserve the single-worker profile.
func validatePGWCS5(v PGWC) error {
	return validateGTPCInterface(v.S5Listen, v.S5Advertise, v.AllowedSGW, "s5", len(v.Workers) > 0)
}

func normalizePGWCPolicy(value *PGWC) error {
	configuredFields := []string{
		value.PolicyAuthTokenFile, value.PolicyTLSCertFile, value.PolicyTLSKeyFile, value.PolicyTLSClientCAFile,
	}
	if strings.TrimSpace(value.PolicyListen) == "" {
		for _, field := range configuredFields {
			if strings.TrimSpace(field) != "" {
				return errors.New("config: PGW-C policy fields require policy_listen")
			}
		}
		if value.PolicyMaxBodyBytes != 0 || value.PolicyMaxInFlight != 0 {
			return errors.New("config: PGW-C policy limits require policy_listen")
		}
		return nil
	}
	listen, err := AddrPort(value.PolicyListen, "policy_listen")
	if err != nil || listen.Port() == 0 || !listen.Addr().Is4() {
		return errors.New("config: policy_listen must be an IPv4 address with a non-zero port")
	}
	if !listen.Addr().IsLoopback() && !netip.MustParsePrefix("10.0.0.0/8").Contains(listen.Addr()) {
		return errors.New("config: policy_listen must use loopback or 10.0.0.0/8 addressing")
	}
	if err := normalizeAbsoluteFile(&value.PolicyAuthTokenFile, "policy_auth_token_file", true); err != nil {
		return err
	}
	tlsFields := []*string{&value.PolicyTLSCertFile, &value.PolicyTLSKeyFile, &value.PolicyTLSClientCAFile}
	tlsCount := 0
	for _, field := range tlsFields {
		if strings.TrimSpace(*field) != "" {
			tlsCount++
		}
	}
	if tlsCount != 0 && tlsCount != len(tlsFields) {
		return errors.New("config: policy TLS certificate, key, and client CA files must be configured together")
	}
	if !listen.Addr().IsLoopback() && tlsCount != len(tlsFields) {
		return errors.New("config: non-loopback policy_listen requires mutual TLS")
	}
	for index, field := range tlsFields {
		if tlsCount == 0 {
			break
		}
		name := []string{"policy_tls_cert_file", "policy_tls_key_file", "policy_tls_client_ca_file"}[index]
		if err := normalizeAbsoluteFile(field, name, true); err != nil {
			return err
		}
	}
	if value.PolicyMaxBodyBytes < 0 || value.PolicyMaxBodyBytes > 1<<20 {
		return errors.New("config: policy_max_body_bytes must be between 1024 and 1048576 when set")
	}
	if value.PolicyMaxBodyBytes == 0 {
		value.PolicyMaxBodyBytes = 64 << 10
	}
	if value.PolicyMaxBodyBytes < 1024 {
		return errors.New("config: policy_max_body_bytes must be between 1024 and 1048576")
	}
	if value.PolicyMaxInFlight < 0 || value.PolicyMaxInFlight > 4096 {
		return errors.New("config: policy_max_in_flight must be between 1 and 4096 when set")
	}
	if value.PolicyMaxInFlight == 0 {
		value.PolicyMaxInFlight = 64
	}
	return nil
}

func normalizeAbsoluteFile(value *string, field string, required bool) error {
	cleaned := strings.TrimSpace(*value)
	if cleaned == "" {
		if required {
			return fmt.Errorf("config: %s is required", field)
		}
		return nil
	}
	cleaned = filepath.Clean(cleaned)
	if !filepath.IsAbs(cleaned) || cleaned == string(filepath.Separator) {
		return fmt.Errorf("config: %s must be an absolute non-root file path", field)
	}
	*value = cleaned
	return nil
}

func normalizePGWUUEPools(value *PGWU) error {
	legacyConfigured := value.APN != "" || value.UEPoolPrefix != "" || value.UEGateway != ""
	if len(value.UEPools) != 0 && legacyConfigured {
		return errors.New("config: ue_pools cannot be combined with legacy top-level APN, ue_pool_prefix, or ue_gateway fields")
	}
	if len(value.UEPools) == 0 {
		if value.APN == "" || value.UEPoolPrefix == "" || value.UEGateway == "" {
			return errors.New("config: kernel-gtp requires ue_pools or one legacy APN, ue_pool_prefix, and ue_gateway")
		}
		value.UEPools = []PGWUUEPool{{APN: value.APN, UEPoolPrefix: value.UEPoolPrefix, UEGateway: value.UEGateway}}
	}
	seen := make(map[string]struct{}, len(value.UEPools))
	prefixes := make([]netip.Prefix, 0, len(value.UEPools))
	for index := range value.UEPools {
		pool := &value.UEPools[index]
		apn, err := normalizeAPNRoute(pool.APN)
		if err != nil {
			return fmt.Errorf("config: ue_pools[%d].apn: %w", index, err)
		}
		if _, exists := seen[apn]; exists {
			return fmt.Errorf("config: ue_pools[%d] duplicates APN %q", index, apn)
		}
		seen[apn] = struct{}{}
		prefix, err := Prefix(pool.UEPoolPrefix, fmt.Sprintf("ue_pools[%d].ue_pool_prefix", index))
		if err != nil {
			return err
		}
		if !prefix.Addr().Is4() || prefix.Bits() < 8 || prefix.Bits() > 30 || !netip.MustParsePrefix("10.0.0.0/8").Contains(prefix.Addr()) {
			return fmt.Errorf("config: ue_pools[%d].ue_pool_prefix must be an IPv4 /8../30 inside 10.0.0.0/8 addressing", index)
		}
		gateway, err := Addr(pool.UEGateway, fmt.Sprintf("ue_pools[%d].ue_gateway", index))
		if err != nil {
			return err
		}
		if !prefix.Contains(gateway) {
			return fmt.Errorf("config: ue_pools[%d].ue_gateway must be inside its UE pool", index)
		}
		for otherIndex, other := range prefixes {
			if prefix.Contains(other.Addr()) || other.Contains(prefix.Addr()) {
				return fmt.Errorf("config: ue_pools[%d].ue_pool_prefix overlaps pool %d", index, otherIndex)
			}
		}
		pool.APN, pool.UEPoolPrefix, pool.UEGateway = apn, prefix.String(), gateway.String()
		prefixes = append(prefixes, prefix)
	}
	if legacyConfigured {
		pool := value.UEPools[0]
		value.APN, value.UEPoolPrefix, value.UEGateway = pool.APN, pool.UEPoolPrefix, pool.UEGateway
	}
	return nil
}

func LoadPGWU(path string) (PGWU, error) {
	var value PGWU
	if err := loadYAML(path, &value); err != nil {
		return PGWU{}, err
	}
	if value.PFCPDSCP > 63 {
		return PGWU{}, errors.New("config: control DSCP must be in the range 0 to 63")
	}
	if value.ManagementListen == "" || value.PFCPListen == "" || value.PFCPAdvertise == "" || len(value.AllowedPGWC) == 0 ||
		value.S5GTPUListen == "" || len(value.AllowedSGWU) == 0 || value.TunnelName == "" {
		return PGWU{}, errors.New("config: PGW-U management, PFCP, S5-U, peer, and tunnel fields are required")
	}
	if value.PFCPEnterpriseID == 10415 {
		return PGWU{}, errors.New("config: PFCP enterprise ID 10415 is reserved for 3GPP")
	}
	if value.DatapathBackend == "" {
		value.DatapathBackend = "userspace-development"
	}
	if err := validatePGWUFastPath(&value); err != nil {
		return PGWU{}, err
	}
	if value.GTPUECN.Enabled() {
		if value.DatapathBackend != "tun-multiqueue" && value.DatapathBackend != "userspace-development" {
			return PGWU{}, errors.New("config: gtpu_ecn requires a portable PGW-U backend")
		}
		allowed, err := Addrs(value.AllowedSGWU, "allowed_sgwu")
		if err != nil {
			return PGWU{}, err
		}
		if err := value.GTPUECN.Validate(allowed); err != nil {
			return PGWU{}, err
		}
	}
	if value.InterSGWEndMarkers && value.DatapathBackend != "tun-multiqueue" {
		return PGWU{}, errors.New("config: inter_sgw_end_markers requires the tun-multiqueue PGW-U")
	}
	if value.TUNTXQueueLength != 0 && value.DatapathBackend != "userspace-development" && value.DatapathBackend != "tun-multiqueue" {
		return PGWU{}, errors.New("config: tun_tx_queue_length requires a portable TUN backend")
	}
	switch value.DatapathBackend {
	case "tun-multiqueue":
		if value.GTPUWorkers < 2 || value.StateFile == "" {
			return PGWU{}, errors.New("config: tun-multiqueue requires multiple explicit gtpu_workers and a durable state_file")
		}
		if len(value.UEPools) != 0 {
			return PGWU{}, errors.New("config: tun-multiqueue binds one APN and its assigned address pools per process")
		}
		if _, err := normalizeAPNRoute(value.APN); err != nil {
			return PGWU{}, err
		}
		if value.UEPoolPrefix == "" && value.UEIPv6PoolPrefix == "" {
			return PGWU{}, errors.New("config: tun-multiqueue needs its assigned IPv4 or IPv6 UE pool")
		}
		if value.UEPoolPrefix != "" {
			v4, err := netip.ParsePrefix(value.UEPoolPrefix)
			gw, gwErr := netip.ParseAddr(value.UEGateway)
			if err != nil || gwErr != nil || !v4.Addr().Is4() || v4.Bits() < 8 || v4.Bits() > 30 || v4 != v4.Masked() || !netip.MustParsePrefix("10.0.0.0/8").Contains(v4.Addr()) || !v4.Contains(gw) || v4.Addr() == gw || !v4.Contains(gw.Next()) {
				return PGWU{}, errors.New("config: invalid worker IPv4 pool or gateway")
			}
		} else if value.UEGateway != "" {
			return PGWU{}, errors.New("config: IPv4 gateway requires a worker IPv4 pool")
		}
		if value.UEIPv6PoolPrefix != "" {
			if _, err := validatePGWCIPv6Pool(value.UEIPv6PoolPrefix, nil); err != nil {
				return PGWU{}, err
			}
		}
	case "userspace-development":
		if value.APN == "" {
			return PGWU{}, errors.New("config: userspace-development requires one APN")
		}
		if len(value.UEPools) != 0 {
			return PGWU{}, errors.New("config: ue_pools require the kernel-gtp datapath")
		}
		if value.Production {
			return PGWU{}, errors.New("config: userspace-development datapath is disabled in production mode")
		}
	case "kernel-gtp":
		if value.KernelGTPOwnerFile == "" {
			return PGWU{}, errors.New("config: kernel-gtp requires kernel_gtp_ownership_file")
		}
		if err := normalizePGWUUEPools(&value); err != nil {
			return PGWU{}, err
		}
	default:
		return PGWU{}, fmt.Errorf("config: PGW-U datapath backend %q is not available in this build", value.DatapathBackend)
	}
	if value.UEIPv6PoolPrefix != "" && value.DatapathBackend != "tun-multiqueue" {
		return PGWU{}, errors.New("config: PGW-U IPv6 pool ownership requires tun-multiqueue")
	}
	if value.GTPUBatchSize != 0 && (value.DatapathBackend == "kernel-gtp" || value.GTPUBatchSize < 1 || value.GTPUBatchSize > 64) {
		return PGWU{}, errors.New("config: gtpu_batch_size requires a portable PGW and a size of 1 to 64")
	}
	if value.GTPUWorkers != 0 && (value.DatapathBackend == "kernel-gtp" || value.GTPUWorkers < 1 || value.GTPUWorkers > 16 || value.GTPUWorkers&(value.GTPUWorkers-1) != 0) {
		return PGWU{}, errors.New("config: gtpu_workers requires a portable PGW and a count of 1, 2, 4, 8 or 16")
	}
	if value.SocketBufferBytes < 0 || value.MaxPacketSize < 0 || value.MaxSessions < 0 || value.MaxPolicyFilters < 0 || value.StateWALMaxBytes < 0 {
		return PGWU{}, errors.New("config: PGW-U size and capacity fields cannot be negative")
	}
	if value.SocketBufferBytes == 0 {
		value.SocketBufferBytes = 16 * 1024 * 1024
	}
	if value.MaxPacketSize == 0 {
		value.MaxPacketSize = 65_535
	}
	if value.DebugListen == "" {
		value.DebugListen = "127.0.0.1:6061"
	}
	if err := requireLoopbackAddrPort(value.DebugListen, "debug_listen"); err != nil {
		return PGWU{}, err
	}
	if value.QERBurstDuration == "" {
		value.QERBurstDuration = "100ms"
	}
	qerBurst, err := Duration(value.QERBurstDuration, "qer_burst_duration")
	if err != nil {
		return PGWU{}, err
	}
	if qerBurst < time.Millisecond || qerBurst > time.Second {
		return PGWU{}, errors.New("config: PGW-U qer_burst_duration must be between 1ms and 1s")
	}
	if value.MaxSessions == 0 {
		value.MaxSessions = 1_000_000
	}
	qci1FieldCount := 0
	for _, field := range []string{value.QCI1S5GTPUListen, value.QCI1TunnelName, value.QCI1KernelGTPOwnerFile} {
		if field != "" {
			qci1FieldCount++
		}
	}
	qci1Configured := qci1FieldCount == 3
	if value.KernelDefaultDSCP != nil || value.KernelQCI1DSCP != nil {
		if value.DatapathBackend != "kernel-gtp" {
			return PGWU{}, errors.New("config: kernel DSCP fields require kernel-gtp")
		}
		if value.KernelDefaultDSCP != nil && *value.KernelDefaultDSCP > 63 || value.KernelQCI1DSCP != nil && *value.KernelQCI1DSCP > 63 {
			return PGWU{}, errors.New("config: kernel DSCP must be 0..63")
		}
		if value.KernelQCI1DSCP != nil && !qci1Configured {
			return PGWU{}, errors.New("config: kernel_qci1_dscp requires the dedicated QCI 1 socket")
		}
	}
	if qci1FieldCount != 0 && !qci1Configured {
		return PGWU{}, errors.New("config: qci1_s5_gtpu_listen, qci1_tunnel_name, and qci1_kernel_gtp_ownership_file must be configured together")
	}
	if value.DatapathBackend != "kernel-gtp" && qci1FieldCount != 0 {
		return PGWU{}, errors.New("config: QCI 1 kernel-GTP fields require the kernel-gtp datapath")
	}
	if value.Production && value.DatapathBackend == "kernel-gtp" && !qci1Configured {
		return PGWU{}, errors.New("config: production kernel-gtp requires the QCI 1 S5-U address, tunnel, and ownership file")
	}
	if value.MaxPolicyFilters == 0 && qci1Configured {
		filters := int64(8_000_000)
		if value.MaxSessions <= 1_000_000 {
			filters = int64(value.MaxSessions) * 8
		}
		if filters < 1_024 {
			filters = 1_024
		}
		if filters > 8_000_000 {
			filters = 8_000_000
		}
		value.MaxPolicyFilters = int(filters)
	}
	if value.MaxPolicyFilters != 0 && !qci1Configured {
		return PGWU{}, errors.New("config: max_policy_filters requires the complete QCI 1 kernel-GTP configuration")
	}
	if !qci1Configured && (value.QCI1RouteTable != 0 || value.QCI1RulePriority != 0 || value.QCI1FirewallMark != 0 || value.QCI1FirewallMask != 0) {
		return PGWU{}, errors.New("config: QCI 1 policy-routing fields require the complete QCI 1 kernel-GTP configuration")
	}
	if qci1Configured {
		if value.QCI1RouteTable == 0 {
			value.QCI1RouteTable = 21_521
		}
		if value.QCI1RulePriority == 0 {
			value.QCI1RulePriority = 10_510
		}
		if value.QCI1FirewallMark == 0 {
			value.QCI1FirewallMark = 0x4c51_0000
		}
		if value.QCI1FirewallMask == 0 {
			value.QCI1FirewallMask = 0xffff_0000
		}
		if value.QCI1RouteTable == 252 || value.QCI1RouteTable == 253 || value.QCI1RouteTable == 254 || value.QCI1RouteTable == 255 {
			return PGWU{}, errors.New("config: qci1_route_table must not use a reserved Linux routing table")
		}
		if value.QCI1FirewallMark&^value.QCI1FirewallMask != 0 {
			return PGWU{}, errors.New("config: qci1_firewall_mark must contain no bits outside qci1_firewall_mask")
		}
	}
	if value.MaxPolicyFilters != 0 && (value.MaxPolicyFilters < 1_024 || value.MaxPolicyFilters > 8_000_000) {
		return PGWU{}, errors.New("config: max_policy_filters must be between 1024 and 8000000")
	}
	if value.StateFile != "" {
		value.StateFile = filepath.Clean(value.StateFile)
		if !filepath.IsAbs(value.StateFile) || value.StateFile == string(filepath.Separator) {
			return PGWU{}, errors.New("config: state_file must be an absolute file path")
		}
		if value.StateWALMaxBytes == 0 {
			value.StateWALMaxBytes = 1 << 30
		}
		if value.StateWALMaxBytes < 1<<20 {
			return PGWU{}, errors.New("config: state_wal_max_bytes must be at least 1048576")
		}
	} else if value.StateWALMaxBytes != 0 {
		return PGWU{}, errors.New("config: state_wal_max_bytes requires state_file")
	}
	if value.Production && value.StateFile == "" {
		return PGWU{}, errors.New("config: production PGW-U requires durable state_file")
	}
	if value.KernelGTPOwnerFile != "" {
		value.KernelGTPOwnerFile = filepath.Clean(value.KernelGTPOwnerFile)
		if !filepath.IsAbs(value.KernelGTPOwnerFile) || value.KernelGTPOwnerFile == string(filepath.Separator) {
			return PGWU{}, errors.New("config: kernel_gtp_ownership_file must be an absolute file path")
		}
	}
	if value.QCI1KernelGTPOwnerFile != "" {
		value.QCI1KernelGTPOwnerFile = filepath.Clean(value.QCI1KernelGTPOwnerFile)
		if !filepath.IsAbs(value.QCI1KernelGTPOwnerFile) || value.QCI1KernelGTPOwnerFile == string(filepath.Separator) {
			return PGWU{}, errors.New("config: qci1_kernel_gtp_ownership_file must be an absolute file path")
		}
		if value.QCI1KernelGTPOwnerFile == value.KernelGTPOwnerFile {
			return PGWU{}, errors.New("config: QCI 1 and default kernel-GTP ownership files must differ")
		}
	}
	if value.KernelGTPHashSize == 0 {
		value.KernelGTPHashSize = 131_072
	}
	mtu, err := value.GTPUPathMTU.innerMTU(value.KernelGTPMTU, 1452)
	if err != nil {
		return PGWU{}, fmt.Errorf("config: kernel_gtp_mtu: %w", err)
	}
	value.KernelGTPMTU = mtu
	if value.KernelGTPHashSize < 1_024 || value.KernelGTPHashSize > 16_777_216 {
		return PGWU{}, errors.New("config: kernel_gtp_hash_size must be between 1024 and 16777216")
	}
	if len(value.TunnelName) > 15 {
		return PGWU{}, errors.New("config: PGW-U tunnel_name must fit Linux's 15-character interface-name limit")
	}
	if len(value.QCI1TunnelName) > 15 {
		return PGWU{}, errors.New("config: PGW-U qci1_tunnel_name must fit Linux's 15-character interface-name limit")
	}
	if value.QCI1TunnelName != "" && value.QCI1TunnelName == value.TunnelName {
		return PGWU{}, errors.New("config: QCI 1 and default tunnel names must differ")
	}
	if value.RetransmitTimeout == "" {
		value.RetransmitTimeout = "1s"
	}
	if value.AssociationTimeout == "" {
		value.AssociationTimeout = "15s"
	}
	if value.GraceWindow == "" {
		value.GraceWindow = "120s"
	}
	if value.MaxRetransmits == 0 {
		value.MaxRetransmits = 3
	}
	if err := validatePFCPProfile("", value.PFCPListen, value.PFCPAdvertise, "", value.AllowedPGWC); err != nil {
		return PGWU{}, err
	}
	if err := validateGTPUInterface(value.S5GTPUListen, "s5_gtpu_listen", value.AllowedSGWU, value.DatapathBackend != "kernel-gtp"); err != nil {
		return PGWU{}, err
	}
	if err := validateGTPUInterface(value.S5GTPUListen, "allowed_epdgu", value.AllowedEPDGU, value.DatapathBackend != "kernel-gtp"); err != nil {
		return PGWU{}, err
	}
	if err := validateGTPUInterface(value.S5GTPUListen, "allowed_twanu", value.AllowedTWANU, value.DatapathBackend != "kernel-gtp"); err != nil {
		return PGWU{}, err
	}
	if _, err := value.AccessPeers(); err != nil {
		return PGWU{}, err
	}
	if value.DatapathBackend == "kernel-gtp" || value.DatapathBackend == "tun-multiqueue" {
		defaultS5, _ := AddrPort(value.S5GTPUListen, "s5_gtpu_listen")
		if defaultS5.Port() != 2152 {
			return PGWU{}, errors.New("config: s5_gtpu_listen must use UDP port 2152 for this backend")
		}
		if qci1Configured {
			if err := requireLodestarAddrPort(value.QCI1S5GTPUListen, "qci1_s5_gtpu_listen"); err != nil {
				return PGWU{}, err
			}
			qci1S5, _ := AddrPort(value.QCI1S5GTPUListen, "qci1_s5_gtpu_listen")
			if qci1S5.Port() != 2152 || qci1S5.Addr() == defaultS5.Addr() {
				return PGWU{}, errors.New("config: qci1_s5_gtpu_listen must use UDP port 2152 on a distinct IPv4 address")
			}
		}
	}
	if err := requireLodestarAddrPort(value.ManagementListen, "management_listen"); err != nil {
		return PGWU{}, err
	}
	for field, duration := range map[string]string{
		"association_timeout": value.AssociationTimeout, "association_grace_window": value.GraceWindow,
		"retransmit_timeout": value.RetransmitTimeout,
	} {
		if _, err := Duration(duration, field); err != nil {
			return PGWU{}, err
		}
	}
	if err := value.GTPUPathEcho.validatePGWU(value); err != nil {
		return PGWU{}, err
	}
	return value, nil
}

func Addr(value, field string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("config: %s: %w", field, err)
	}
	return addr.Unmap(), nil
}

func AddrPort(value, field string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("config: %s: %w", field, err)
	}
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), nil
}

func requireLoopbackAddrPort(value, field string) error {
	address, err := AddrPort(value, field)
	if err != nil {
		return err
	}
	if !address.Addr().IsLoopback() || address.Port() == 0 {
		return fmt.Errorf("config: %s must be a loopback address with a non-zero port", field)
	}
	return nil
}

func Addrs(values []string, field string) ([]netip.Addr, error) {
	out := make([]netip.Addr, len(values))
	for index, value := range values {
		addr, err := Addr(value, fmt.Sprintf("%s[%d]", field, index))
		if err != nil {
			return nil, err
		}
		out[index] = addr
	}
	return out, nil
}

func Duration(value, field string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("config: %s must be a positive Go duration", field)
	}
	return duration, nil
}

// EchoInterval parses echo_interval for the gateway packages: zero selects
// their default, a negative value disables path management.
func EchoInterval(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 {
		return 0, errors.New("config: echo_interval must be a non-negative Go duration (0s disables Echo)")
	}
	if duration == 0 {
		return -1, nil
	}
	return duration, nil
}

// PathFailureReleaseAfter parses path_failure_release_after for the gateway
// packages. Empty disables the release (zero). Otherwise it must be a positive
// Go duration, and echo_interval must leave Echo path management on, because
// Echo is what detects the path failure (TS 29.274 clause 7.1).
func PathFailureReleaseAfter(value, echoInterval string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, errors.New("config: path_failure_release_after must be a positive Go duration")
	}
	echo, err := EchoInterval(echoInterval)
	if err != nil {
		return 0, err
	}
	if echo < 0 {
		return 0, errors.New("config: path_failure_release_after needs Echo path management (echo_interval is 0s)")
	}
	return duration, nil
}

// RestoredStateAfter parses restored_state_after. Empty disables the guard
// (zero). Otherwise it must be a Go duration of at least a minute, so that an
// ordinary restart never looks like a restored backup, and it needs a
// state_file to guard.
func RestoredStateAfter(value, stateFile string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute {
		return 0, errors.New("config: restored_state_after must be a Go duration of at least 1m")
	}
	if stateFile == "" {
		return 0, errors.New("config: restored_state_after needs a state_file")
	}
	return duration, nil
}

func NonNegativeDuration(value, field string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 {
		return 0, fmt.Errorf("config: %s must be a non-negative Go duration", field)
	}
	return duration, nil
}

func Prefix(value, field string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("config: %s: %w", field, err)
	}
	return prefix.Masked(), nil
}

func load(path string, destination any) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return loadYAML(path, destination)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config %s: %w", path, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode config %s: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config %s: trailing JSON value", path)
	}
	return nil
}

func loadYAML(path string, destination any) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config %s: %w", path, err)
	}
	defer file.Close()
	decoder := yaml.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.KnownFields(true)
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode config %s: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config %s: trailing YAML document", path)
	}
	return nil
}

func loadSubscriberSalt(destination *string, path string) error {
	if *destination == "" {
		contents, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("config: read subscriber salt file: %w", err)
		}
		*destination = strings.TrimSpace(string(contents))
	}
	if len(*destination) < 16 {
		return errors.New("config: subscriber salt must contain at least 16 characters")
	}
	return nil
}

func normalizeControlState(path *string, maxBytes *int64) error {
	if *maxBytes < 0 {
		return errors.New("config: state_wal_max_bytes cannot be negative")
	}
	cleaned := strings.TrimSpace(*path)
	if cleaned == "" {
		if *maxBytes != 0 {
			return errors.New("config: state_wal_max_bytes requires state_file")
		}
		*path = ""
		return nil
	}
	cleaned = filepath.Clean(cleaned)
	if !filepath.IsAbs(cleaned) || cleaned == string(filepath.Separator) {
		return errors.New("config: state_file must be an absolute non-root file path")
	}
	if *maxBytes == 0 {
		*maxBytes = 1 << 30
	}
	if *maxBytes < 1<<20 {
		return errors.New("config: state_wal_max_bytes must be at least 1048576")
	}
	*path = cleaned
	return nil
}

func normalizeReconcileWorkers(workers *int) error {
	if *workers < 0 || *workers > 1024 {
		return errors.New("config: reconcile_workers must be between 1 and 1024 when set")
	}
	if *workers == 0 {
		*workers = 64
	}
	return nil
}

func requireLodestarIPv4(value, field string) error {
	addr, err := Addr(value, field)
	if err != nil {
		return err
	}
	if !addr.Is4() || !netip.MustParsePrefix("10.0.0.0/8").Contains(addr) {
		return fmt.Errorf("config: %s must use 10.0.0.0/8 addressing", field)
	}
	return nil
}

func requireLodestarAddrPort(value, field string) error {
	address, err := AddrPort(value, field)
	if err != nil {
		return err
	}
	if address.Port() == 0 {
		return fmt.Errorf("config: %s requires a non-zero port", field)
	}
	return requireLodestarIPv4(address.Addr().String(), field)
}

func requireLodestarAddresses(values []string, field string) error {
	for index, value := range values {
		if err := requireLodestarIPv4(value, fmt.Sprintf("%s[%d]", field, index)); err != nil {
			return err
		}
	}
	return nil
}

func requireLodestarURL(value, field string) error {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return fmt.Errorf("config: %s must be an HTTP(S) URL", field)
	}
	return requireLodestarIPv4(parsed.Hostname(), field)
}

// InvertedMMEARPPeers returns the allowed MME addresses whose S11 convention
// differs from the fixed S5 and process convention. Omitted peers inherit it.
func (value SGWC) InvertedMMEARPPeers() ([]netip.Addr, error) {
	var peers []netip.Addr
	for key, encoding := range value.MMEARPPreemptionEncoding {
		addr, err := netip.ParseAddr(key)
		if err != nil || !pfcp.EndpointAddress(addr) || !slices.Contains(value.AllowedMME, key) {
			return nil, fmt.Errorf("config: mme_arp_preemption_encoding key %q must be an IPv4 address in allowed_mme", key)
		}
		if encoding != "legacy" && encoding != "3gpp" {
			return nil, fmt.Errorf("config: mme_arp_preemption_encoding for %s must be legacy or 3gpp", addr)
		}
		if (encoding == "3gpp") != (value.ARPPreemptionEncoding != "legacy") {
			peers = append(peers, addr)
		}
	}
	return peers, nil
}

func validateARPEncoding(value string) error {
	switch value {
	case "", "legacy", "3gpp":
		return nil
	}
	return fmt.Errorf("config: arp_preemption_encoding %q must be legacy or 3gpp", value)
}

// SGWCUserPlaneSelection restricts and weighs the PDN connections one SGW-U
// takes (TS 23.214 clause 5.12.3).
type SGWCUserPlaneSelection struct {
	Name     string   `json:"name" yaml:"name"`
	APNs     []string `json:"apns,omitempty" yaml:"apns,omitempty"`
	TACs     []uint16 `json:"tacs,omitempty" yaml:"tacs,omitempty"`
	ENBIDs   []uint32 `json:"enbIds,omitempty" yaml:"enb_ids,omitempty"`
	Capacity uint32   `json:"capacity,omitempty" yaml:"capacity,omitempty"`
	// Drain stops new PDN connections on this SGW-U; existing ones stay.
	Drain bool `json:"drain,omitempty" yaml:"drain,omitempty"`
}

// SGWCUserPlane is one additional SGW-U of an SGW-C.
type SGWCUserPlane struct {
	SGWCUserPlaneSelection `yaml:",inline"`
	PFCPRemote             string `json:"pfcpRemote" yaml:"pfcp_remote"`
	AccessIP               string `json:"accessIp" yaml:"access_ip"`
	CoreIP                 string `json:"coreIp" yaml:"core_ip"`
}

func validateSGWCUserPlanes(value SGWC) error {
	names := map[string]bool{"": true}
	remotes := map[string]bool{value.PFCPRemote: true}
	primary := "primary"
	if value.PrimaryUserPlane != nil && value.PrimaryUserPlane.Name != "" {
		primary = value.PrimaryUserPlane.Name
	}
	names[primary] = true
	check := func(s SGWCUserPlaneSelection) error {
		for _, apn := range s.APNs {
			if strings.TrimSpace(apn) == "" {
				return errors.New("config: SGW-U APNs must not be empty")
			}
		}
		for _, enb := range s.ENBIDs {
			if enb >= 1<<20 {
				return errors.New("config: SGW-U enb_ids are 20-bit macro eNodeB IDs")
			}
		}
		if s.Capacity > 1_000_000 {
			return errors.New("config: SGW-U capacity must be at most 1000000")
		}
		return nil
	}
	if value.PrimaryUserPlane != nil {
		if err := check(*value.PrimaryUserPlane); err != nil {
			return err
		}
	}
	if value.UserPlaneFailoverAfter != "" || value.UserPlaneFailoverRate != 0 {
		after, err := time.ParseDuration(value.UserPlaneFailoverAfter)
		if err != nil || after < 5*time.Second || len(value.AdditionalUserPlanes) == 0 || value.UserPlaneFailoverRate < 0 || value.UserPlaneFailoverRate > 1000 {
			return errors.New("config: user_plane_failover_after needs additional_user_planes and at least 5s; user_plane_failover_rate is 0-1000 PDNs per second")
		}
	}
	for _, plane := range value.AdditionalUserPlanes {
		if names[plane.Name] || strings.ContainsAny(plane.Name, "\"\\\n") {
			return fmt.Errorf("config: additional_user_planes need unique names, got %q", plane.Name)
		}
		names[plane.Name] = true
		remote, err := netip.ParseAddrPort(plane.PFCPRemote)
		if err != nil || remote.Port() == 0 || remotes[plane.PFCPRemote] {
			return fmt.Errorf("config: SGW-U %q needs its own pfcp_remote address:port", plane.Name)
		}
		remotes[plane.PFCPRemote] = true
		for _, ip := range []string{plane.AccessIP, plane.CoreIP} {
			if _, err := netip.ParseAddr(ip); err != nil {
				return fmt.Errorf("config: SGW-U %q needs access_ip and core_ip", plane.Name)
			}
		}
		if err := check(plane.SGWCUserPlaneSelection); err != nil {
			return err
		}
	}
	return nil
}
