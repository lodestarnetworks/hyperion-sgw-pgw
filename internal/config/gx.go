package config

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// PredefinedDefaultRule identifies the operator's default-bearer catch-all rule.
type PredefinedDefaultRule struct {
	Name string `yaml:"name"`
	QCI  uint8  `yaml:"qci"`
	ARP  uint8  `yaml:"arp"`
}

// GxPeer describes the two ends of an operator-private Diameter association.
type GxPeer struct {
	// Optional access information for new Gx sessions on this private peer.
	SendInitialEUTRANLocation bool `yaml:"send_initial_eutran_location,omitempty" json:",omitempty"`
	// ReportLocation honours the PCRF's location Event-Triggers (TS 29.212
	// 5.3.7): the PGW asks the MME for location reports and forwards each to
	// the PCRF in a CCR-U. It also answers Change Notification on S5.
	ReportLocation bool `yaml:"report_location,omitempty" json:",omitempty"`

	// StandardFailureCauses answers a failed initial Gx authorization with
	// the GTP cause that matches the failure (TS 29.274 clause 8.4) instead
	// of #72 "System failure": #73 when the PCRF is unreachable, busy or
	// timed out, #93 for a subscriber the PCRF does not know, #94 for other
	// PCRF refusals.
	StandardFailureCauses bool `yaml:"standard_failure_causes,omitempty" json:",omitempty"`
	// SupportedFeatures advertises the Gx features this PCEF supports in
	// CCR-I (TS 29.212 clause 5.4.1): Feature-List-ID 1 with the Rel8 bit,
	// with the M bit cleared so a Rel-7 PCRF still accepts the request.
	SupportedFeatures bool `yaml:"supported_features,omitempty" json:",omitempty"`
	// PCRFRestart handles Gx sessions the PCRF lost when it restarted (TS
	// 29.212 clause 4.5.21, TS 23.007 clause 17.1A.2): "" (off), "keep"
	// (stop sending CCR-U for them, keep the PDN connection) or "release"
	// (also release the PDN connection with cause "Reactivation requested").
	PCRFRestart string `yaml:"pcrf_restart,omitempty" json:",omitempty"`
	// PCRFRestartOriginState also treats a higher Origin-State-Id from the
	// PCRF as a restart that lost every Gx session established before it.
	// Only for a PCRF whose Origin-State-Id changes exactly when it loses
	// its sessions (not for two PCRF hosts with different values sharing
	// one database).
	PCRFRestartOriginState bool `yaml:"pcrf_restart_origin_state,omitempty" json:",omitempty"`
	// PCRFRestartReleaseRate paces releases, PDN connections per second
	// (default 20).
	PCRFRestartReleaseRate int `yaml:"pcrf_restart_release_rate,omitempty" json:",omitempty"`
	// ReportInitialRuleFailures accepts a CCA-I that installs PCC rules this
	// PCEF cannot apply at attach and reports each one in a CCR-U as
	// INACTIVE (TS 29.212 clause 4.5.12, pull mode) instead of rejecting
	// the PDN connection. Needs async_rule_reports.
	ReportInitialRuleFailures bool `yaml:"report_initial_rule_failures,omitempty" json:",omitempty"`
	// ReportAccessChanges honours the PCRF's RAT_CHANGE and
	// UE_TIME_ZONE_CHANGE Event-Triggers (TS 29.212 clause 5.3.7): a
	// changed RAT or UE time zone seen on S5 goes to the PCRF in a CCR-U.
	// Needs async_rule_reports.
	ReportAccessChanges bool `yaml:"report_access_changes,omitempty" json:",omitempty"`

	ReportBearerLoss       bool                             `yaml:"report_bearer_loss,omitempty" json:",omitempty"`
	ChargingAddress        string                           `yaml:"charging_address,omitempty" json:",omitempty"`
	PredefinedDefaultRules map[string]PredefinedDefaultRule `yaml:"predefined_default_rules,omitempty" json:",omitempty"`
	SendEquipmentAndNumber bool                             `yaml:"send_equipment_and_number" json:",omitempty"`
	RetainSubscribedQoS    bool                             `yaml:"retain_subscribed_qos" json:",omitempty"`
	AuthorizeDefaultQoS    bool                             `yaml:"authorize_default_qos" json:",omitempty"`
	// Preserve the legacy synchronous RAA for peers without rule reporting.
	UpdateAPNAMBR    bool   `yaml:"update_apn_ambr" json:",omitempty"`
	SessionRelease   bool   `yaml:"session_release" json:",omitempty"`
	AsyncRuleReports bool   `yaml:"async_rule_reports" json:",omitempty"`
	OriginHost       string `yaml:"origin_host"`
	OriginRealm      string `yaml:"origin_realm"`
	PeerHost         string `yaml:"peer_host"`
	PeerRealm        string `yaml:"peer_realm"`
	BindIP           string `yaml:"bind_ip"`
	PeerAddress      string `yaml:"peer_address"`
}

var gxLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func (c GxPeer) Validate() error {
	if c.ChargingAddress != "" {
		addr, err := netip.ParseAddr(c.ChargingAddress)
		if err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
			return errors.New("gx: charging_address must identify a unicast charging node")
		}
	}
	if c.UpdateAPNAMBR && !c.AsyncRuleReports {
		return errors.New("gx: update_apn_ambr requires async_rule_reports")
	}
	if c.SessionRelease && !c.AsyncRuleReports {
		return errors.New("gx: session_release requires async_rule_reports")
	}
	if c.ReportAccessChanges && !c.AsyncRuleReports {
		return errors.New("gx: report_access_changes requires async_rule_reports")
	}
	if c.ReportInitialRuleFailures && !c.AsyncRuleReports {
		return errors.New("gx: report_initial_rule_failures requires async_rule_reports")
	}
	if c.ReportLocation && !c.AsyncRuleReports {
		return errors.New("gx: report_location requires async_rule_reports")
	}
	switch c.PCRFRestart {
	case "", "keep", "release":
	default:
		return errors.New("gx: pcrf_restart must be keep or release")
	}
	if c.PCRFRestartOriginState && c.PCRFRestart == "" {
		return errors.New("gx: pcrf_restart_origin_state requires pcrf_restart")
	}
	if c.PCRFRestartReleaseRate < 0 || c.PCRFRestartReleaseRate > 1000 || c.PCRFRestartReleaseRate != 0 && c.PCRFRestart != "release" {
		return errors.New("gx: pcrf_restart_release_rate must be 1-1000 PDNs per second with pcrf_restart: release")
	}
	if len(c.PredefinedDefaultRules) > 0 && !c.AsyncRuleReports {
		return errors.New("gx: predefined default rules require async_rule_reports")
	}
	for apn, rule := range c.PredefinedDefaultRules {
		normalized, err := normalizeAPNRoute(apn)
		if err != nil || normalized != apn || len(rule.Name) == 0 || len(rule.Name) > 255 || strings.TrimSpace(rule.Name) != rule.Name || rule.QCI < 5 || rule.QCI > 9 || rule.ARP < 1 || rule.ARP > 15 {
			return errors.New("gx: invalid predefined default rule APN, name, QCI or ARP")
		}
		for _, r := range rule.Name {
			if r < 33 || r > 126 {
				return errors.New("gx: predefined default rule names must use printable ASCII")
			}
		}
	}
	for _, name := range []string{c.OriginHost, c.OriginRealm, c.PeerHost, c.PeerRealm} {
		if len(name) > 253 {
			return errors.New("gx: invalid Diameter identity")
		}
		for _, label := range strings.Split(name, ".") {
			if !gxLabel.MatchString(label) {
				return errors.New("gx: invalid Diameter identity")
			}
		}
	}
	if strings.EqualFold(c.OriginHost, c.PeerHost) {
		return errors.New("gx: local and remote Origin-Host must differ")
	}
	bind, err := netip.ParseAddr(c.BindIP)
	peer, pe := netip.ParseAddrPort(c.PeerAddress)
	allowed := func(a netip.Addr) bool { return a.Is4() && (a.IsPrivate() || a.IsLoopback()) }
	if err != nil || pe != nil || !allowed(bind) || !allowed(peer.Addr()) || peer.Port() == 0 {
		return errors.New("gx: expected private local address and private PCRF endpoint")
	}
	return nil
}

// legacyGxDedicatedRulesAPN is the APN name that releases before
// gx_dedicated_rules existed allowed dedicated Gx rules on.
const legacyGxDedicatedRulesAPN = "ims"

// GxDedicatedRulesEnabled resolves gx_dedicated_rules for this profile. An
// unset flag keeps the behaviour of releases before the flag existed:
// dedicated rules on the APN named "ims" only. legacy reports that the APN
// name, not the flag, decided; the operator should then set the flag.
func (p PGWCAPNProfile) GxDedicatedRulesEnabled() (enabled, legacy bool) {
	if p.GxDedicatedRules != nil {
		return *p.GxDedicatedRules, false
	}
	return p.APN == legacyGxDedicatedRulesAPN, true
}

// LegacyGxDedicatedRuleNotices lists, for each APN profile without an
// explicit gx_dedicated_rules, how its name decided the setting.
func LegacyGxDedicatedRuleNotices(profiles []PGWCAPNProfile) []string {
	var notices []string
	for _, profile := range profiles {
		if enabled, legacy := profile.GxDedicatedRulesEnabled(); legacy {
			notices = append(notices, fmt.Sprintf("APN %q has no gx_dedicated_rules; the legacy name rule sets it to %v. Set gx_dedicated_rules explicitly.", profile.APN, enabled))
		}
	}
	return notices
}
