package main

import (
	"errors"
	"fmt"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// sgwcIdentitySettings names the settings sgwcStateIdentity covers, as the
// operator writes them. A test keeps it in step with the identity.
const sgwcIdentitySettings = "s11_listen, s11_advertise, allowed_mme, s5_listen, s5_advertise, pgw_control, pgw_routes, require_explicit_pgw_route, pfcp_listen, pfcp_advertise, pfcp_remote, sgwu_access_ip, sgwu_core_ip and subscriber_salt"

// An identity mismatch is detected before the journal records are replayed.
func explainStateIdentity(err error) error {
	if !errors.Is(err, controlstate.ErrIdentityMismatch) {
		return err
	}
	return fmt.Errorf("%w. compare the original %s settings before restart. A full replay verifies the journal records. For a drained SGW-C, see the state export procedure in deploy/release/state-identity.txt", err, sgwcIdentitySettings)
}

// checkState compares value with the identity of its primary state journal.
// It reads the journal header only and takes no lock, so an operator can run
// it beside the running SGW-C before restarting it with value.
func checkState(value config.SGWC) (string, error) {
	if value.StateFile == "" {
		return "SGW-C keeps no durable state with this configuration; nothing to check", nil
	}
	identity, err := sgwcStateIdentity(value)
	if err != nil {
		return "", err
	}
	found, err := session.CheckWALIdentity(value.StateFile, identity)
	switch {
	case err != nil:
		return "", explainStateIdentity(err)
	case !found:
		return fmt.Sprintf("SGW-C has no state at %s yet; it starts fresh with this configuration", value.StateFile), nil
	default:
		return fmt.Sprintf("SGW-C journal header at %s matches this configuration", value.StateFile), nil
	}
}
