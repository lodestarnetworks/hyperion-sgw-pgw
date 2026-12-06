package pfcp

import (
	"fmt"
	"net/netip"
)

// PathReportIEs builds a single address-only path report for Sxa or Sxb.
// TS 29.244 clauses 7.4.5.1.2–3 and 8.2.69–70.
func PathReportIEs(node, peer netip.Addr, recovered bool) ([]IE, error) {
	if !EndpointAddress(node) || !EndpointAddress(peer) {
		return nil, fmt.Errorf("%w: invalid path report address", ErrMalformedIE)
	}
	nodeIE, err := NewNodeIDIE(node, "")
	if err != nil {
		return nil, err
	}
	family := byte(2)
	if peer.Is6() {
		family = 1
	}
	group, flag := IEUserPlanePathFailureReport, byte(1)
	if recovered {
		group, flag = IEUserPlanePathRecoveryReport, 2
	}
	item := IE{Type: IERemoteGTPUPeer, Value: append([]byte{family}, peer.AsSlice()...)}
	report, err := NewGroupedIE(group, item)
	if err != nil {
		return nil, err
	}
	return []IE{nodeIE, {Type: IENodeReportType, Value: []byte{flag}}, report}, nil
}

type NodePathReport struct {
	Node              netip.Addr
	NodeFQDN          string
	Failed, Recovered []netip.Addr
}

type PathReportError struct {
	Cause       uint8
	OffendingIE uint16
}

func (e PathReportError) Error() string {
	return fmt.Sprintf("pfcp: path report cause %d at IE %d", e.Cause, e.OffendingIE)
}

// DecodeNodePathReport validates the complete notification before publishing
// any peer. Both bits may be set for distinct remote peers. Each group may
// carry multiple Remote GTP-U Peer IEs (TS 29.244 tables 7.4.5.1.2/3-1).
func DecodeNodePathReport(ies []IE) (NodePathReport, error) {
	var report NodePathReport
	single := func(typ uint16, absent uint8) (IE, error) {
		values := FindAllIEs(ies, typ)
		if len(values) == 0 {
			return IE{}, PathReportError{absent, typ}
		}
		if len(values) != 1 {
			return IE{}, PathReportError{CauseMandatoryIEIncorrect, typ}
		}
		return values[0], nil
	}
	node, err := single(IENodeID, CauseMandatoryIEMissing)
	if err != nil {
		return report, err
	}
	report.Node, report.NodeFQDN, err = node.NodeID()
	if err != nil || (report.NodeFQDN == "" && !EndpointAddress(report.Node)) {
		return report, PathReportError{CauseMandatoryIEIncorrect, IENodeID}
	}
	kind, err := single(IENodeReportType, CauseMandatoryIEMissing)
	if err != nil {
		return report, err
	}
	if len(kind.Value) == 0 || kind.Value[0] == 0 {
		return report, PathReportError{CauseMandatoryIEIncorrect, IENodeReportType}
	}
	if kind.Value[0]&^byte(3) != 0 {
		return report, PathReportError{CauseServiceNotSupported, IENodeReportType}
	}
	seen := make(map[netip.Addr]bool)
	for _, part := range []struct {
		typ   uint16
		flag  uint8
		peers *[]netip.Addr
	}{
		{IEUserPlanePathFailureReport, 1, &report.Failed}, {IEUserPlanePathRecoveryReport, 2, &report.Recovered},
	} {
		if kind.Value[0]&part.flag == 0 {
			if _, ok := FindIE(ies, part.typ); ok {
				return report, PathReportError{CauseMandatoryIEIncorrect, part.typ}
			}
			continue
		}
		group, err := single(part.typ, CauseConditionalIEMissing)
		if err != nil {
			return report, err
		}
		children, err := group.Children()
		if err != nil {
			return report, PathReportError{CauseMandatoryIEIncorrect, part.typ}
		}
		endpoints := FindAllIEs(children, IERemoteGTPUPeer)
		if len(endpoints) == 0 {
			return report, PathReportError{CauseMandatoryIEMissing, IERemoteGTPUPeer}
		}
		for _, ie := range endpoints {
			if len(ie.Value) == 0 {
				return report, PathReportError{CauseMandatoryIEIncorrect, IERemoteGTPUPeer}
			}
			flags := ie.Value[0] & 0x1f
			if flags&0x1c != 0 {
				return report, PathReportError{CauseServiceNotSupported, IERemoteGTPUPeer}
			}
			ip, ok := netip.AddrFromSlice(ie.Value[1:])
			if !ok || !EndpointAddress(ip) || (flags != 1 || !ip.Is6()) && (flags != 2 || !ip.Is4()) || seen[ip] {
				return report, PathReportError{CauseMandatoryIEIncorrect, IERemoteGTPUPeer}
			}
			seen[ip] = true
			*part.peers = append(*part.peers, ip)
		}
	}
	return report, nil
}

// ParsePathReport decodes this gateway's one-peer, address-only report profile.
func ParsePathReport(ies []IE) (node, peer netip.Addr, recovered bool, err error) {
	report, err := DecodeNodePathReport(ies)
	if err != nil {
		return node, peer, false, err
	}
	if !report.Node.IsValid() || len(report.Failed)+len(report.Recovered) != 1 {
		return node, peer, false, ErrMalformedIE
	}
	if len(report.Recovered) == 1 {
		return report.Node, report.Recovered[0], true, nil
	}
	return report.Node, report.Failed[0], false, nil
}
