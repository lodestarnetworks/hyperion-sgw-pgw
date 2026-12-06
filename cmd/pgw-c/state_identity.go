package main

import (
	"errors"
	"fmt"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// pgwcIdentitySettings names the settings config.PGWCStateIdentity covers,
// as the operator writes them. A test keeps it in step with the
// identity.
const pgwcIdentitySettings = "s5_listen, s5_advertise, allowed_sgw, pfcp_listen, pfcp_advertise, pfcp_remote, pfcp_enterprise_id, pgwu_user_ip, pgwu_qci1_user_ip, pgwu_workers, subscriber_salt, the gx peer apart from its feature switches, and for each APN (apn_profiles, or the top-level APN settings) its apn, ue_pool_prefix, ue_ipv6_pool_prefix, ue_gateway, dns_ipv4, dns_ipv6, pcscf_ipv4, pcscf_ipv6, ipv4_link_mtu, apn_ambr_uplink_bps and apn_ambr_downlink_bps"

// An identity mismatch is detected before the journal records are replayed.
func explainStateIdentity(err error) error {
	if !errors.Is(err, controlstate.ErrIdentityMismatch) {
		return err
	}
	return fmt.Errorf("%w. compare the original %s settings before restart. A full replay verifies the journal records. For a PGW-C configuration change, see the controlled restart guidance in deploy/release/state-identity.txt", err, pgwcIdentitySettings)
}

// checkState compares value with the identity of its primary state journal.
// It reads the journal header only and takes no lock, so an operator can run
// it beside the running PGW-C before restarting it with value.
func checkState(value config.PGWC) (string, error) {
	if value.StateFile == "" {
		return "PGW-C keeps no durable state with this configuration; nothing to check", nil
	}
	identity, err := pgwcStateIdentity(value)
	if err != nil {
		return "", err
	}
	found, err := session.CheckWALIdentity(value.StateFile, identity)
	switch {
	case err != nil:
		return "", explainStateIdentity(err)
	case !found:
		return fmt.Sprintf("PGW-C has no state at %s yet; it starts fresh with this configuration", value.StateFile), nil
	default:
		return fmt.Sprintf("PGW-C journal header at %s matches this configuration", value.StateFile), nil
	}
}
