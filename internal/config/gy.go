package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// GyPeer is one OCS endpoint, preferred in the order listed.
type GyPeer struct {
	Host    string `yaml:"host" json:"host"`
	Realm   string `yaml:"realm" json:"realm"`
	Address string `yaml:"address" json:"address"`
}

// GyRatingGroup is one rating group charged online on an APN (TS 32.299
// clause 7.1.9 Rating-Group, 7.1.13 Service-Identifier). The requested units
// go into Requested-Service-Unit; zero lets the OCS choose.
type GyRatingGroup struct {
	RatingGroup       uint32 `yaml:"rating_group" json:"ratingGroup"`
	ServiceIdentifier uint32 `yaml:"service_identifier,omitempty" json:"serviceIdentifier,omitempty"`
	RequestedOctets   uint64 `yaml:"requested_octets,omitempty" json:"requestedOctets,omitempty"`
	RequestedSeconds  uint32 `yaml:"requested_seconds,omitempty" json:"requestedSeconds,omitempty"`
}

// Gy configures online charging (TS 32.299, RFC 4006 Diameter
// Credit-Control). Absent, nothing changes. Every bearer of an online-charged
// PDN, dedicated bearers included, counts against the APN's one rating
// group: classifying traffic into several needs PCC rules with Rating-Group,
// which this release does not map.
type Gy struct {
	OriginHost  string   `yaml:"origin_host" json:"originHost"`
	OriginRealm string   `yaml:"origin_realm" json:"originRealm"`
	BindIP      string   `yaml:"bind_ip" json:"bindIP"`
	Peers       []GyPeer `yaml:"peers" json:"peers"`
	// ServiceContextID defaults to 32251@3gpp.org (TS 32.251 clause 7.1.2).
	ServiceContextID string `yaml:"service_context_id,omitempty" json:"serviceContextId,omitempty"`
	// Tx bounds every request (RFC 4006 section 13), 10s by default.
	Tx string `yaml:"tx,omitempty" json:"tx,omitempty"`
	// FailureHandling applies until the OCS sends its own: terminate (the
	// default), continue, or retry_and_terminate (RFC 4006 section 8.14).
	FailureHandling string                     `yaml:"failure_handling,omitempty" json:"failureHandling,omitempty"`
	APNs            map[string][]GyRatingGroup `yaml:"apns" json:"apns"`

	// Identity-bearing fields. Each sends personal data to the OCS and
	// needs Lodestar's privacy sign-off. Without them the OCS gets the
	// salted subscriber key as END_USER_PRIVATE.
	SendIMSI         bool `yaml:"send_imsi,omitempty" json:"sendImsi,omitempty"`
	SendMSISDN       bool `yaml:"send_msisdn,omitempty" json:"sendMsisdn,omitempty"`
	SendIMEISV       bool `yaml:"send_imeisv,omitempty" json:"sendImeisv,omitempty"`
	SendUserLocation bool `yaml:"send_user_location,omitempty" json:"sendUserLocation,omitempty"`
}

// GyTx returns the request timer.
func (g Gy) GyTx() time.Duration {
	if g.Tx == "" {
		return 10 * time.Second
	}
	value, _ := time.ParseDuration(g.Tx)
	return value
}

func validDiameterIdentity(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !gxLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Validate checks the Gy section like the Gx one: private IPv4 endpoints
// and well-formed Diameter identities.
func (g Gy) Validate() error {
	if !validDiameterIdentity(g.OriginHost) || !validDiameterIdentity(g.OriginRealm) {
		return errors.New("gy: invalid origin_host or origin_realm")
	}
	private := func(a netip.Addr) bool { return a.Is4() && (a.IsPrivate() || a.IsLoopback()) }
	bind, err := netip.ParseAddr(g.BindIP)
	if err != nil || !private(bind) {
		return errors.New("gy: bind_ip must be a private IPv4 address")
	}
	if len(g.Peers) == 0 || len(g.Peers) > 4 {
		return errors.New("gy: one to four OCS peers are required")
	}
	for index, peer := range g.Peers {
		if !validDiameterIdentity(peer.Host) || !validDiameterIdentity(peer.Realm) || strings.EqualFold(peer.Host, g.OriginHost) {
			return fmt.Errorf("gy: peer %d has an invalid Diameter identity", index)
		}
		address, err := netip.ParseAddrPort(peer.Address)
		if err != nil || !private(address.Addr()) || address.Port() == 0 {
			return fmt.Errorf("gy: peer %d address must be a private IPv4 endpoint", index)
		}
	}
	if g.Tx != "" {
		tx, err := time.ParseDuration(g.Tx)
		if err != nil || tx < time.Second || tx > time.Minute {
			return errors.New("gy: tx must be between 1s and 1m")
		}
	}
	switch g.FailureHandling {
	case "", "terminate", "continue", "retry_and_terminate":
	default:
		return errors.New("gy: failure_handling must be terminate, continue or retry_and_terminate")
	}
	if len(g.ServiceContextID) > 253 {
		return errors.New("gy: service_context_id is too long")
	}
	if len(g.APNs) == 0 {
		return errors.New("gy: at least one online-charged APN is required")
	}
	for apn, groups := range g.APNs {
		normalized, err := normalizeAPNRoute(apn)
		if err != nil || normalized != apn {
			return fmt.Errorf("gy: invalid APN %q", apn)
		}
		if len(groups) != 1 {
			return fmt.Errorf("gy: APN %q needs exactly one rating group", apn)
		}
		seen := make(map[uint32]bool, len(groups))
		for _, group := range groups {
			if seen[group.RatingGroup] {
				return fmt.Errorf("gy: APN %q repeats rating group %d", apn, group.RatingGroup)
			}
			seen[group.RatingGroup] = true
		}
	}
	return nil
}
