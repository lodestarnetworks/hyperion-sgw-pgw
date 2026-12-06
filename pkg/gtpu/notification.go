package gtpu

// UnsupportedRequiredExtension returns the first extension the LTE profile
// would need to interpret but does not implement. Only relayed G-PDUs have
// the intermediate-node exemption in this profile (TS 29.281 clause 5.2.1).
func (h Header) UnsupportedRequiredExtension(intermediate bool) uint8 {
	if intermediate && h.MessageType == MessageGPDU {
		return h.relayRequired
	}
	return h.endpointRequired
}

// SupportedExtensionsNotification lists the UDP Port extension implemented
// by this profile. The Extension Header Type List uses a one-octet length
// (TS 29.281 clauses 7.2.3 and 8.5), and both TEID and sequence value are zero.
func SupportedExtensionsNotification() []byte {
	wire, _ := Marshal(Header{MessageType: MessageSupportedExtensionHeaders, Sequence: true}, []byte{141, 1, 0x40})
	return wire
}
