// Package pathreport sends node-scoped path state to the controller of an active route.
package pathreport

import (
	"context"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"strings"
)

func Send(ctx context.Context, endpoint *transport.Endpoint, assoc *association.Manager, node, peer netip.Addr, owner echo.Owner, recovered bool, withOwner func(func(echo.Owner)), current func(func() error) error) error {
	ies, err := pfcp.PathReportIEs(node, peer, recovered)
	if err != nil {
		return err
	}
	response, err := endpoint.DoGuarded(ctx, owner.Controller, pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageNodeReportRequest}, IEs: ies}, func(write func() error) error {
		result := errors.New("PFCP path report superseded")
		withOwner(func(now echo.Owner) {
			if now == owner {
				result = current(write)
			}
		})
		return result
	})
	if err != nil {
		return err
	}
	causes := pfcp.FindAllIEs(response.IEs, pfcp.IECause)
	nodes := pfcp.FindAllIEs(response.IEs, pfcp.IENodeID)
	if response.Header.HasSEID || len(causes) != 1 || len(nodes) != 1 {
		return errors.New("invalid PFCP Node Report Response")
	}
	cause, err := causes[0].Cause()
	if err != nil || cause != pfcp.CauseRequestAccepted {
		return fmt.Errorf("PFCP Node Report Response cause %d", cause)
	}
	addr, fqdn, err := nodes[0].NodeID()
	if err != nil {
		return err
	}
	for _, record := range assoc.Snapshot() {
		if record.Peer == owner.Controller.Addr() && addr == record.NodeAddress && strings.EqualFold(fqdn, record.NodeFQDN) {
			return nil
		}
	}
	return errors.New("PFCP Node Report Response node differs from associated controller")
}
