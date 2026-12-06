package pfcpclient

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// SDFPlan is one standards-based PFCP packet-filter instruction derived from
// a TS 24.008 TFT packet filter. A packet filter without an explicit protocol
// and with ports expands into separate TCP and UDP plans because RFC 6733 does
// not permit port matching with the wildcard "ip" protocol.
type SDFPlan struct {
	PacketFilterID uint8
	Direction      gtpv2.TFTDirection
	Precedence     uint32
	Filter         pfcp.SDFFilter
}

func SDFPlansFromTFT(tft gtpv2.TrafficFlowTemplate) ([]SDFPlan, error) {
	switch tft.Operation {
	case gtpv2.TFTOperationCreate, gtpv2.TFTOperationAddFilters, gtpv2.TFTOperationReplaceFilters:
	default:
		return nil, fmt.Errorf("pgwc PFCP: TFT operation %d does not install packet filters", tft.Operation)
	}
	if len(tft.Filters) == 0 {
		return nil, fmt.Errorf("pgwc PFCP: TFT has no packet filters")
	}
	plans := make([]SDFPlan, 0, len(tft.Filters))
	for index, packetFilter := range tft.Filters {
		if packetFilter.Direction != gtpv2.TFTDirectionDownlink && packetFilter.Direction != gtpv2.TFTDirectionUplink && packetFilter.Direction != gtpv2.TFTDirectionBidirectional {
			return nil, fmt.Errorf("pgwc PFCP: packet filter %d has unsupported direction %d", index, packetFilter.Direction)
		}
		filter, err := packetFilter.IP()
		if err != nil {
			return nil, fmt.Errorf("pgwc PFCP: packet filter %d: %w", index, err)
		}
		descriptions, err := flowDescriptions(filter)
		if err != nil {
			return nil, fmt.Errorf("pgwc PFCP: packet filter %d: %w", index, err)
		}
		for _, description := range descriptions {
			plans = append(plans, SDFPlan{
				PacketFilterID: packetFilter.ID,
				Direction:      packetFilter.Direction,
				Precedence:     uint32(packetFilter.Precedence),
				Filter: pfcp.SDFFilter{
					HasFlowDescription: true,
					FlowDescription:    description.String(),
					HasToSTrafficClass: filter.HasTypeOfService,
					ToSTrafficClass:    filter.TypeOfService,
					ToSTrafficMask:     filter.TypeOfServiceMask,
				},
			})
		}
	}
	return plans, nil
}

func flowDescriptions(filter gtpv2.IPv4PacketFilter) ([]pfcp.IPv4FlowDescription, error) {
	base := pfcp.IPv4FlowDescription{}
	var err error
	if filter.HasRemoteAddress {
		base.SourceAny, base.SourcePrefix, err = flowPrefix(filter.RemoteAddress, filter.RemoteAddressMask)
		if err != nil {
			return nil, fmt.Errorf("remote address: %w", err)
		}
	} else {
		base.SourceAny = true
	}
	if filter.HasLocalAddress {
		base.DestinationAny, base.DestinationPrefix, err = flowPrefix(filter.LocalAddress, filter.LocalAddressMask)
		if err != nil {
			return nil, fmt.Errorf("local address: %w", err)
		}
	} else {
		base.DestinationAssigned = true
	}
	if filter.HasRemotePort {
		base.SourcePort = pfcp.PortRange{Present: true, Low: filter.RemotePortLow, High: filter.RemotePortHigh}
	}
	if filter.HasLocalPort {
		base.DestinationPort = pfcp.PortRange{Present: true, Low: filter.LocalPortLow, High: filter.LocalPortHigh}
	}
	hasPorts := filter.HasRemotePort || filter.HasLocalPort
	if filter.HasProtocol {
		if hasPorts && filter.Protocol != 6 && filter.Protocol != 17 && filter.Protocol != 132 {
			return nil, fmt.Errorf("port components require TCP, UDP, or SCTP, got protocol %d", filter.Protocol)
		}
		base.Protocol = filter.Protocol
		return []pfcp.IPv4FlowDescription{base}, nil
	}
	if !hasPorts {
		base.AnyProtocol = true
		return []pfcp.IPv4FlowDescription{base}, nil
	}
	tcp, udp := base, base
	tcp.Protocol, udp.Protocol = 6, 17
	return []pfcp.IPv4FlowDescription{tcp, udp}, nil
}

func flowPrefix(address, mask netip.Addr) (bool, netip.Prefix, error) {
	if !address.IsValid() || !mask.IsValid() || address.BitLen() != mask.BitLen() || address.Is4In6() || mask.Is4In6() {
		return false, netip.Prefix{}, fmt.Errorf("address and mask must share an IP family")
	}
	ones, bits := net.IPMask(mask.AsSlice()).Size()
	if bits != address.BitLen() {
		return false, netip.Prefix{}, fmt.Errorf("non-contiguous IP mask %s", mask)
	}
	return false, netip.PrefixFrom(address, ones).Masked(), nil
}
