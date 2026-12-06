package config

import (
	"encoding/json"
	"sort"
	"strings"
)

// PGWCStateIdentity encodes the canonical role binding shared with stopped migration tools.
func PGWCStateIdentity(value PGWC) ([]byte, error) {
	allowedSGW := append([]string(nil), value.AllowedSGW...)
	sort.Strings(allowedSGW)
	type apnProfile struct {
		UEIPv6PoolPrefix   string   `json:"ue_ipv6_pool_prefix,omitempty"`
		DNSIPv6            []string `json:"dns_ipv6,omitempty"`
		PCSCFIPv6          []string `json:"pcscf_ipv6,omitempty"`
		APN                string   `json:"apn"`
		UEPoolPrefix       string   `json:"ue_pool_prefix"`
		UEGateway          string   `json:"ue_gateway"`
		DNSIPv4            []string `json:"dns_ipv4"`
		PCSCFIPv4          []string `json:"pcscf_ipv4"`
		IPv4LinkMTU        uint16   `json:"ipv4_link_mtu"`
		APNAMBRUplinkBPS   uint64   `json:"apn_ambr_uplink_bps"`
		APNAMBRDownlinkBPS uint64   `json:"apn_ambr_downlink_bps"`
	}
	configured := append([]PGWCAPNProfile(nil), value.APNProfiles...)
	if len(configured) == 0 {
		configured = []PGWCAPNProfile{{
			APN: value.APN, UEPoolPrefix: value.UEPoolPrefix, UEIPv6PoolPrefix: value.UEIPv6PoolPrefix, DNSIPv6: value.DNSIPv6, PCSCFIPv6: value.PCSCFIPv6, UEGateway: value.UEGateway,
			DNSIPv4: append([]string(nil), value.DNSIPv4...), PCSCFIPv4: append([]string(nil), value.PCSCFIPv4...),
			IPv4LinkMTU: value.IPv4LinkMTU, APNAMBRUplinkBPS: value.APNAMBRUplinkBPS,
			APNAMBRDownlinkBPS: value.APNAMBRDownlinkBPS,
		}}
	}
	profiles := make([]apnProfile, 0, len(configured))
	for _, profile := range configured {
		profiles = append(profiles, apnProfile{
			APN: strings.ToLower(strings.TrimSpace(profile.APN)), UEIPv6PoolPrefix: profile.UEIPv6PoolPrefix, DNSIPv6: profile.DNSIPv6, PCSCFIPv6: profile.PCSCFIPv6, UEPoolPrefix: profile.UEPoolPrefix,
			UEGateway: profile.UEGateway, DNSIPv4: append([]string(nil), profile.DNSIPv4...),
			PCSCFIPv4: append([]string(nil), profile.PCSCFIPv4...), IPv4LinkMTU: profile.IPv4LinkMTU,
			APNAMBRUplinkBPS: profile.APNAMBRUplinkBPS, APNAMBRDownlinkBPS: profile.APNAMBRDownlinkBPS,
		})
	}
	sort.Slice(profiles, func(left, right int) bool { return profiles[left].APN < profiles[right].APN })
	// Answer timing does not change the owner of a PGW session or its journal.
	gxIdentity := value.Gx
	if gxIdentity != nil {
		legacy := *gxIdentity
		legacy.PredefinedDefaultRules = nil
		legacy.AsyncRuleReports = false
		legacy.SessionRelease = false
		legacy.UpdateAPNAMBR = false
		legacy.ReportBearerLoss = false
		legacy.AuthorizeDefaultQoS = false
		legacy.RetainSubscribedQoS = false
		legacy.SendEquipmentAndNumber = false
		legacy.SendInitialEUTRANLocation = false
		legacy.ReportLocation = false
		legacy.ChargingAddress = ""
		legacy.StandardFailureCauses = false
		legacy.SupportedFeatures = false
		legacy.PCRFRestart = ""
		legacy.PCRFRestartOriginState = false
		legacy.PCRFRestartReleaseRate = 0
		legacy.ReportInitialRuleFailures = false
		legacy.ReportAccessChanges = false
		gxIdentity = &legacy
	}
	return json.Marshal(struct {
		Schema           uint8        `json:"schema"`
		Component        string       `json:"component"`
		S5Listen         string       `json:"s5_listen"`
		S5Advertise      string       `json:"s5_advertise"`
		AllowedSGW       []string     `json:"allowed_sgw"`
		PFCPListen       string       `json:"pfcp_listen"`
		PFCPAdvertise    string       `json:"pfcp_advertise"`
		PFCPRemote       string       `json:"pfcp_remote"`
		PFCPEnterpriseID uint16       `json:"pfcp_enterprise_id"`
		PGWUUserIP       string       `json:"pgwu_user_ip"`
		PGWUQCI1UserIP   string       `json:"pgwu_qci1_user_ip"`
		APNProfiles      []apnProfile `json:"apn_profiles"`
		SubscriberSecret string       `json:"subscriber_secret"`
		Workers          []PGWCWorker `json:"pgwu_workers,omitempty"`
		Gx               *GxPeer      `json:"gx,omitempty"`
	}{
		Schema: 4, Component: "pgw-c", S5Listen: value.S5Listen, S5Advertise: value.S5Advertise,
		AllowedSGW: allowedSGW, PFCPListen: value.PFCPListen, PFCPAdvertise: value.PFCPAdvertise,
		PFCPRemote: value.PFCPRemote, PFCPEnterpriseID: value.PFCPEnterpriseID,
		PGWUUserIP: value.PGWUUserIP, PGWUQCI1UserIP: value.PGWUQCI1UserIP,
		APNProfiles: profiles, SubscriberSecret: value.SubscriberSalt, Workers: value.Workers, Gx: gxIdentity,
	})
}
