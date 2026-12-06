package gtpv2

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Protocol and container identifiers from the Protocol Configuration Options
// element used by LTE IPv4 PDNs.
const (
	PCOProtocolPPP uint8 = 0

	PCOContainerIPCP          uint16 = 0x8021
	PCOContainerPCSCFIPv6     uint16 = 0x0001
	PCOContainerDNSServerIPv6 uint16 = 0x0003
	PCOContainerPCSCFIPv4     uint16 = 0x000c
	PCOContainerDNSServerIPv4 uint16 = 0x000d
	PCOContainerIPv4LinkMTU   uint16 = 0x0010
	PCOContainerLocalAddrTFT  uint16 = 0x0011
	PCOContainerPCSCFReselect uint16 = 0x0012

	IPCPConfigureRequest uint8 = 1
	IPCPConfigureAck     uint8 = 2
	IPCPConfigureNak     uint8 = 3
	IPCPOptionIPv4       uint8 = 3
	IPCPOptionPrimaryDNS uint8 = 129
	IPCPOptionSecondDNS  uint8 = 131

	// TS 24.008 10.5.6.3 allows a UE to use the first three P-CSCF addresses per family.
	MaxPCSCFAddresses       = 3
	MaxPCOLength            = 251
	MaxEPCOLength           = 65000
	IEEPCO            uint8 = 197
	maxPCOContainers        = 32
	maxIPCPRequests         = 4
)

// PCOContainer is one PPP protocol or 3GPP container carried by PCO. Contents
// is always owned by the struct and never aliases a parsed packet.
type PCOContainer struct {
	ID       uint16
	Contents []byte
}

// PCO is the bounded, defensive representation of TS 24.008 Protocol
// Configuration Options.
type PCO struct {
	Extension             bool
	ConfigurationProtocol uint8
	Containers            []PCOContainer
}

// PCOResponseProfile contains APN policy values that are returned only when
// the UE asks for the corresponding PCO container.
type PCOResponseProfile struct {
	DNSIPv6     []netip.Addr
	PCSCFIPv6   []netip.Addr
	DNSIPv4     []netip.Addr
	PCSCFIPv4   []netip.Addr
	IPv4LinkMTU uint16
}

func NewPCOIE(instance uint8, pco PCO) (IE, error) {
	return encodePCO(instance, pco, false)
}

// NewEPCOIE encodes network-to-UE extended PCO.
func NewEPCOIE(instance uint8, pco PCO) (IE, error) {
	return encodePCO(instance, pco, true)
}

// TS 24.008 10.5.6.3 reserves two length octets for specific directional
// ePCO containers. DNS, P-CSCF and protocol identifiers use one in both forms.
func pcoHeaderLength(id uint16, extended, uplink bool) int {
	if extended {
		switch id {
		case 0x0041, 0x0051, 0x0056:
			return 4
		case 0x0023, 0x0024, 0x0030, 0x0031, 0x0032:
			if !uplink {
				return 4
			}
		}
	}
	return 3
}

func encodePCO(instance uint8, pco PCO, extended bool) (IE, error) {
	if instance > 15 || pco.ConfigurationProtocol > 7 || len(pco.Containers) > maxPCOContainers {
		return IE{}, fmt.Errorf("%w: invalid PCO header or container count", ErrMalformedIE)
	}
	typ, maxLen := uint8(IEPCO), MaxPCOLength
	if extended {
		typ, maxLen = IEEPCO, MaxEPCOLength
	}
	value := []byte{pco.ConfigurationProtocol}
	if pco.Extension {
		value[0] |= 0x80
	}
	for _, c := range pco.Containers {
		n := len(c.Contents)
		h := pcoHeaderLength(c.ID, extended, false)
		if len(value)+h+n > maxLen || (h == 3 && n > 255) {
			return IE{}, fmt.Errorf("%w: excessive PCO container length", ErrMalformedIE)
		}
		value = binary.BigEndian.AppendUint16(value, c.ID)
		if h == 4 {
			value = binary.BigEndian.AppendUint16(value, uint16(n))
		} else {
			value = append(value, byte(n))
		}
		value = append(value, c.Contents...)
	}
	return IE{Type: typ, Instance: instance, Value: value}, nil
}

// PCO decodes UE-to-network PCO/ePCO.
func (ie IE) PCO() (PCO, error) { return ie.decodePCO(true) }

// DownlinkPCO decodes PCO/ePCO in a network response.
func (ie IE) DownlinkPCO() (PCO, error) { return ie.decodePCO(false) }

func (ie IE) decodePCO(uplink bool) (PCO, error) {
	extended := ie.Type == IEEPCO
	maxLen := MaxPCOLength
	if extended {
		maxLen = MaxEPCOLength
	}
	// APCO has the PCO value format (TS 29.274 clause 8.68).
	if (!extended && ie.Type != IEPCO && ie.Type != IEAPCO) || len(ie.Value) < 1 || len(ie.Value) > maxLen {
		return PCO{}, fmt.Errorf("%w: invalid PCO IE", ErrMalformedIE)
	}
	out := PCO{Extension: ie.Value[0]&0x80 != 0, ConfigurationProtocol: ie.Value[0] & 7, Containers: make([]PCOContainer, 0, min((len(ie.Value)-1)/3, 8))}
	for data := ie.Value[1:]; len(data) > 0; {
		if len(out.Containers) >= maxPCOContainers || len(data) < 3 {
			return PCO{}, fmt.Errorf("%w: truncated or excessive PCO containers", ErrMalformedIE)
		}
		id := binary.BigEndian.Uint16(data)
		h := pcoHeaderLength(id, extended, uplink)
		if len(data) < h {
			return PCO{}, fmt.Errorf("%w: truncated PCO length", ErrMalformedIE)
		}
		n := int(data[2])
		if h == 4 {
			n = int(binary.BigEndian.Uint16(data[2:4]))
		}
		if n > len(data)-h {
			return PCO{}, fmt.Errorf("%w: truncated PCO container", ErrMalformedIE)
		}
		out.Containers = append(out.Containers, PCOContainer{ID: id, Contents: append([]byte(nil), data[h:h+n]...)})
		data = data[h+n:]
	}
	return out, nil
}

// BuildPCOResponse implements the IPv4 DNS and link-MTU negotiation used by
// LTE handsets. It supports both direct 3GPP DNS containers and DNS options
// nested in an IPCP Configure-Request.
func BuildPCOResponse(request PCO, profile PCOResponseProfile) (PCO, error) {
	dns, err := normalizePCOIPv4(profile.DNSIPv4, "DNS server", 2)
	if err != nil {
		return PCO{}, err
	}
	pcscf, err := normalizePCOIPv4(profile.PCSCFIPv4, "P-CSCF", MaxPCSCFAddresses)
	if err != nil {
		return PCO{}, err
	}
	ipv6 := map[uint16][]netip.Addr{PCOContainerDNSServerIPv6: profile.DNSIPv6, PCOContainerPCSCFIPv6: profile.PCSCFIPv6}
	if len(profile.DNSIPv6) > 2 || len(profile.PCSCFIPv6) > MaxPCSCFAddresses {
		return PCO{}, fmt.Errorf("%w: too many IPv6 PCO addresses", ErrMalformedIE)
	}
	for _, addresses := range ipv6 {
		for _, addr := range addresses {
			if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
				return PCO{}, fmt.Errorf("%w: invalid IPv6 PCO address", ErrMalformedIE)
			}
		}
	}
	response := PCO{
		Extension:             request.Extension,
		ConfigurationProtocol: request.ConfigurationProtocol,
		Containers:            make([]PCOContainer, 0, len(request.Containers)),
	}
	directDNSAnswered := false
	pcscfAnswered := false
	mtuAnswered := false
	ipcpRequests := 0
	for _, container := range request.Containers {
		switch container.ID {
		case PCOContainerDNSServerIPv6, PCOContainerPCSCFIPv6:
			for _, addr := range ipv6[container.ID] {
				raw := addr.As16()
				response.Containers = append(response.Containers, PCOContainer{ID: container.ID, Contents: raw[:]})
			}
			delete(ipv6, container.ID)
		case PCOContainerIPCP:
			if ipcpRequests >= maxIPCPRequests {
				continue
			}
			contents, answer, err := buildIPCPResponse(container.Contents, dns)
			if err != nil {
				return PCO{}, err
			}
			if answer {
				response.Containers = append(response.Containers, PCOContainer{ID: container.ID, Contents: contents})
				ipcpRequests++
			}
		case PCOContainerDNSServerIPv4:
			if directDNSAnswered {
				continue
			}
			for _, address := range dns {
				raw := address.As4()
				response.Containers = append(response.Containers, PCOContainer{ID: container.ID, Contents: append([]byte(nil), raw[:]...)})
			}
			directDNSAnswered = true
		case PCOContainerPCSCFIPv4:
			if pcscfAnswered {
				continue
			}
			for _, address := range pcscf {
				raw := address.As4()
				response.Containers = append(response.Containers, PCOContainer{ID: container.ID, Contents: append([]byte(nil), raw[:]...)})
			}
			pcscfAnswered = true
		case PCOContainerIPv4LinkMTU:
			if mtuAnswered || profile.IPv4LinkMTU == 0 {
				continue
			}
			contents := make([]byte, 2)
			binary.BigEndian.PutUint16(contents, profile.IPv4LinkMTU)
			response.Containers = append(response.Containers, PCOContainer{ID: container.ID, Contents: contents})
			mtuAnswered = true
		}
	}
	if _, err := NewPCOIE(0, response); err != nil {
		return PCO{}, err
	}
	return response, nil
}

func normalizePCOIPv4(addresses []netip.Addr, purpose string, limit int) ([]netip.Addr, error) {
	if len(addresses) > limit {
		return nil, fmt.Errorf("%w: PCO supports at most %d IPv4 %s addresses", ErrMalformedIE, limit, purpose)
	}
	out := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("%w: invalid PCO IPv4 %s", ErrMalformedIE, purpose)
		}
		out = append(out, address.Unmap())
	}
	return out, nil
}

func buildIPCPResponse(request []byte, dns []netip.Addr) ([]byte, bool, error) {
	if len(request) < 4 {
		return nil, false, fmt.Errorf("%w: truncated IPCP packet", ErrMalformedIE)
	}
	packetLength := int(binary.BigEndian.Uint16(request[2:4]))
	if packetLength != len(request) || packetLength < 4 {
		return nil, false, fmt.Errorf("%w: invalid IPCP packet length", ErrMalformedIE)
	}
	if request[0] != IPCPConfigureRequest {
		return nil, false, nil
	}
	// The UE asks with 0.0.0.0 placeholders. A Configure-Nak carries the values
	// the network wants used (RFC 1332, RFC 1877), as other PGWs answer.
	response := []byte{IPCPConfigureNak, request[1], 0, 4}
	for offset := 4; offset < len(request); {
		if len(request)-offset < 2 {
			return nil, false, fmt.Errorf("%w: truncated IPCP option", ErrMalformedIE)
		}
		optionType := request[offset]
		optionLength := int(request[offset+1])
		if optionLength < 2 || optionLength > len(request)-offset {
			return nil, false, fmt.Errorf("%w: invalid IPCP option length", ErrMalformedIE)
		}
		switch optionType {
		case IPCPOptionPrimaryDNS:
			if optionLength < 6 {
				return nil, false, fmt.Errorf("%w: short primary DNS IPCP option", ErrMalformedIE)
			}
			if len(dns) > 0 {
				response = appendIPCPDNS(response, optionType, dns[0])
			}
		case IPCPOptionSecondDNS:
			if optionLength < 6 {
				return nil, false, fmt.Errorf("%w: short secondary DNS IPCP option", ErrMalformedIE)
			}
			if len(dns) > 1 {
				response = appendIPCPDNS(response, optionType, dns[1])
			}
		}
		offset += optionLength
	}
	binary.BigEndian.PutUint16(response[2:4], uint16(len(response)))
	return response, true, nil
}

func appendIPCPDNS(target []byte, optionType uint8, address netip.Addr) []byte {
	raw := address.As4()
	target = append(target, optionType, 6)
	return append(target, raw[:]...)
}
