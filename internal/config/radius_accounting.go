package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

// RadiusServer is one accounting server. The shared secret is read from a
// file (mode 0600, owned by the service user) so it never sits in the YAML.
type RadiusServer struct {
	Address    string `yaml:"address" json:"address"`
	SecretFile string `yaml:"secret_file" json:"secretFile"`
}

// RadiusAccounting configures RADIUS accounting on SGi (TS 29.061 clause
// 16.3, RFC 2866). Absent, nothing is sent. It has two forms:
//   - collector, nas_identifier and secret_file (the form of the earlier
//     Start/Stop-only client): Start and Stop for every PDN to one
//     collector, with Acct-Status-Type, Acct-Session-Id, NAS-Identifier and
//     Event-Timestamp only;
//   - servers: one to four servers with failover and the TS 29.061
//     attribute set, Interim-Updates and the privacy switches.
type RadiusAccounting struct {
	Collector  string         `yaml:"collector,omitempty" json:"collector,omitempty"`
	SecretFile string         `yaml:"secret_file,omitempty" json:"secretFile,omitempty"`
	Servers    []RadiusServer `yaml:"servers,omitempty" json:"servers,omitempty"`
	// BindIP is the local source address; empty lets the kernel choose.
	BindIP        string `yaml:"bind_ip,omitempty" json:"bindIP,omitempty"`
	NASIPAddress  string `yaml:"nas_ip_address" json:"nasIPAddress"`
	NASIdentifier string `yaml:"nas_identifier,omitempty" json:"nasIdentifier,omitempty"`
	// InterimInterval spaces Interim-Updates (at least 1m); empty sends none.
	InterimInterval string `yaml:"interim_interval,omitempty" json:"interimInterval,omitempty"`
	// APNs limits accounting to these APNs; empty accounts every APN.
	APNs []string `yaml:"apns,omitempty" json:"apns,omitempty"`
	// Timeout and Attempts govern retransmission per server (RFC 2866 2).
	Timeout  string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Attempts int    `yaml:"attempts,omitempty" json:"attempts,omitempty"`
	// UserName is subscriber_key (default), imsi, msisdn or apn.
	UserName string `yaml:"user_name,omitempty" json:"userName,omitempty"`

	// Identity-bearing attributes. Each sends personal data to the
	// accounting servers and needs Lodestar's privacy sign-off; all need
	// charging_identity_key_file.
	SendIMSI         bool `yaml:"send_imsi,omitempty" json:"sendImsi,omitempty"`
	SendMSISDN       bool `yaml:"send_msisdn,omitempty" json:"sendMsisdn,omitempty"`
	SendIMEISV       bool `yaml:"send_imeisv,omitempty" json:"sendImeisv,omitempty"`
	SendUserLocation bool `yaml:"send_user_location,omitempty" json:"sendUserLocation,omitempty"`
	// SendUEAddress sends Framed-IP-Address and Framed-IPv6-Prefix. Off,
	// records lack those TS 29.061 attributes (table 16.4.7.1-1), which some
	// accounting servers expect; on, it needs the privacy sign-off and
	// charging_identity_key_file (the address waits in the sealed vault).
	SendUEAddress bool `yaml:"send_ue_address,omitempty" json:"sendUeAddress,omitempty"`
}

// SessionOnly reports the collector form: Start and Stop with the four
// session attributes.
func (r RadiusAccounting) SessionOnly() bool { return r.Collector != "" }

// Targets lists the servers in order: the collector, or the servers.
func (r RadiusAccounting) Targets() []RadiusServer {
	if r.SessionOnly() {
		return []RadiusServer{{Address: r.Collector, SecretFile: r.SecretFile}}
	}
	return r.Servers
}

// NeedsIdentities reports whether the accounting repeats raw identities in
// later records, which needs the identity vault.
func (r RadiusAccounting) NeedsIdentities() bool {
	return r.SendIMSI || r.SendMSISDN || r.SendIMEISV || r.SendUEAddress || r.UserName == "imsi" || r.UserName == "msisdn"
}

// Interim returns the Interim-Update interval, zero for none.
func (r RadiusAccounting) Interim() time.Duration {
	value, _ := time.ParseDuration(r.InterimInterval)
	return value
}

// RequestTimeout returns the per-attempt timeout: 1s for the collector
// form, as before, 3s for servers.
func (r RadiusAccounting) RequestTimeout() time.Duration {
	value, err := time.ParseDuration(r.Timeout)
	if err != nil || value <= 0 {
		if r.SessionOnly() {
			return time.Second
		}
		return 3 * time.Second
	}
	return value
}

func (r RadiusAccounting) Validate() error {
	if r.Collector != "" && len(r.Servers) != 0 {
		return errors.New("radius_accounting: set collector or servers, not both")
	}
	if r.SessionOnly() {
		return r.validateCollector()
	}
	if r.SecretFile != "" {
		return errors.New("radius_accounting: secret_file belongs to collector; each server has its own")
	}
	if len(r.Servers) == 0 || len(r.Servers) > 4 {
		return errors.New("radius_accounting: one to four servers are required")
	}
	for index, server := range r.Servers {
		address, err := netip.ParseAddrPort(server.Address)
		if err != nil || !address.Addr().IsGlobalUnicast() && !address.Addr().IsLoopback() || address.Port() == 0 {
			return fmt.Errorf("radius_accounting: server %d needs a unicast address and port", index)
		}
		if !filepath.IsAbs(server.SecretFile) {
			return fmt.Errorf("radius_accounting: server %d needs an absolute secret_file", index)
		}
	}
	if r.BindIP != "" {
		if _, err := netip.ParseAddr(r.BindIP); err != nil {
			return errors.New("radius_accounting: invalid bind_ip")
		}
	}
	if address, err := netip.ParseAddr(r.NASIPAddress); err != nil || !address.Is4() {
		return errors.New("radius_accounting: nas_ip_address must be an IPv4 address")
	}
	if len(r.NASIdentifier) > 253 {
		return errors.New("radius_accounting: nas_identifier is too long")
	}
	if r.InterimInterval != "" {
		if value, err := time.ParseDuration(r.InterimInterval); err != nil || value < time.Minute || value > 24*time.Hour {
			return errors.New("radius_accounting: interim_interval must be between 1m and 24h")
		}
	}
	if r.Timeout != "" {
		if value, err := time.ParseDuration(r.Timeout); err != nil || value < 100*time.Millisecond || value > 30*time.Second {
			return errors.New("radius_accounting: timeout must be between 100ms and 30s")
		}
	}
	if r.Attempts < 0 || r.Attempts > 10 {
		return errors.New("radius_accounting: attempts must be between 1 and 10")
	}
	switch r.UserName {
	case "", "subscriber_key", "imsi", "msisdn", "apn":
	default:
		return errors.New("radius_accounting: user_name must be subscriber_key, imsi, msisdn or apn")
	}
	for _, apn := range r.APNs {
		if normalized, err := normalizeAPNRoute(apn); err != nil || normalized != apn {
			return fmt.Errorf("radius_accounting: invalid APN %q", apn)
		}
	}
	return nil
}

// validateCollector checks the collector form with the earlier client's
// rules, and refuses the settings it does not carry.
func (r RadiusAccounting) validateCollector() error {
	address, err := netip.ParseAddrPort(r.Collector)
	if err != nil || address.Port() == 0 || !address.Addr().IsGlobalUnicast() && !address.Addr().IsLoopback() && !address.Addr().IsLinkLocalUnicast() {
		return errors.New("radius_accounting: collector must be a unicast IP address and UDP port")
	}
	if len(r.NASIdentifier) == 0 || len(r.NASIdentifier) > 253 || strings.IndexFunc(r.NASIdentifier, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
		return errors.New("radius_accounting: nas_identifier must contain 1..253 visible ASCII characters")
	}
	if r.SecretFile == "" {
		return errors.New("radius_accounting: secret_file is required")
	}
	if r.NASIPAddress != "" || r.InterimInterval != "" || len(r.APNs) != 0 || r.UserName != "" ||
		r.SendIMSI || r.SendMSISDN || r.SendIMEISV || r.SendUserLocation || r.SendUEAddress {
		return errors.New("radius_accounting: nas_ip_address, interim_interval, apns, user_name and the send_ switches need servers instead of collector")
	}
	if r.BindIP != "" {
		if _, err := netip.ParseAddr(r.BindIP); err != nil {
			return errors.New("radius_accounting: invalid bind_ip")
		}
	}
	if r.Timeout != "" {
		if value, err := time.ParseDuration(r.Timeout); err != nil || value < 100*time.Millisecond || value > 30*time.Second {
			return errors.New("radius_accounting: timeout must be between 100ms and 30s")
		}
	}
	if r.Attempts < 0 || r.Attempts > 10 {
		return errors.New("radius_accounting: attempts must be between 1 and 10")
	}
	return nil
}
