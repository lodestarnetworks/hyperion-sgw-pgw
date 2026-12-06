package gtpv2

import "fmt"

// Message is a decoded GTPv2-C message with lossless unknown-IE retention.
type Message struct {
	Header Header
	IEs    []IE
}

func ParseMessage(packet []byte) (Message, error) {
	header, payload, err := Parse(packet)
	if err != nil {
		return Message{}, err
	}
	if header.Piggybacked || header.FrameLength != len(packet) {
		return Message{}, fmt.Errorf("%w: use ParseMessages for piggybacked or bundled data", ErrInvalidHeader)
	}
	if err := ValidateScope(header); err != nil {
		return Message{}, err
	}
	ies, err := ParseIEs(payload)
	if err != nil {
		return Message{}, err
	}
	return Message{Header: header, IEs: ies}, nil
}

// ParseMessages decodes one or more GTPv2-C messages in a UDP datagram and
// enforces the piggyback flag relationship between frames.
func ParseMessages(packet []byte) ([]Message, error) {
	messages := make([]Message, 0, 2)
	for len(packet) > 0 {
		header, payload, err := Parse(packet)
		if err != nil {
			return nil, err
		}
		if err := ValidateScope(header); err != nil {
			return nil, err
		}
		ies, err := ParseIEs(payload)
		if err != nil {
			return nil, err
		}
		messages = append(messages, Message{Header: header, IEs: ies})
		packet = packet[header.FrameLength:]
		if len(packet) > 0 && !header.Piggybacked {
			return nil, fmt.Errorf("%w: trailing frame without piggyback flag", ErrInvalidHeader)
		}
		if len(packet) == 0 && header.Piggybacked {
			return nil, fmt.Errorf("%w: piggyback flag without following frame", ErrInvalidHeader)
		}
		if len(messages) > 2 {
			return nil, fmt.Errorf("%w: more than two piggybacked messages", ErrInvalidHeader)
		}
	}
	return messages, nil
}

// MarshalBinary emits the 3GPP TS 29.274 section 5.5 header and IEs
// into a single caller-owned datagram.
func (m Message) MarshalBinary() ([]byte, error) {
	size, err := iesWireSize(m.IEs)
	if err != nil {
		return nil, err
	}
	packet, err := allocatePacket(m.Header, size)
	if err != nil {
		return nil, err
	}
	putIEs(packet[len(packet)-size:], m.IEs)
	return packet, nil
}

func (m Message) Clone() Message {
	out := Message{Header: m.Header, IEs: make([]IE, len(m.IEs))}
	for index, ie := range m.IEs {
		out.IEs[index] = ie.Clone()
	}
	return out
}

func (m Message) Find(typ, instance uint8) (IE, bool) {
	return FindIE(m.IEs, typ, instance)
}

func (m *Message) Upsert(ie IE) {
	m.IEs = UpsertIE(m.IEs, ie)
}

func (m *Message) Remove(typ, instance uint8) {
	m.IEs = RemoveIE(m.IEs, typ, instance)
}

// AcceptedBearerContext verifies a single grouped bearer result (TS 29.274,
// tables 7.2.16-1/2). An expected EBI of zero permits a newly assigned EBI.
// Legacy peers return the grouped EBI with instance one in some responses.
func (m Message) AcceptedBearerContext(expectedEBI uint8) ([]IE, uint8, error) {
	contexts := FindAllIEs(m.IEs, IEBearerContext, 0)
	if len(contexts) != 1 {
		return nil, 0, fmt.Errorf("%w: response bearer-context count %d", ErrMalformedIE, len(contexts))
	}
	children, err := contexts[0].Children()
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid bearer context", ErrMalformedIE)
	}
	ebis := append(FindAllIEs(children, IEEBI, 0), FindAllIEs(children, IEEBI, 1)...)
	if len(ebis) != 1 || len(ebis[0].Value) != 1 {
		return nil, 0, fmt.Errorf("%w: bearer context must contain one EBI", ErrMalformedIE)
	}
	ebiIE := ebis[0]
	contextCauses := FindAllIEs(children, IECause, 0)
	if len(contextCauses) != 1 {
		return nil, 0, fmt.Errorf("%w: bearer context must contain one Cause", ErrMalformedIE)
	}
	ebi, err := ebiIE.EBI()
	if err != nil || expectedEBI != 0 && ebi != expectedEBI {
		return nil, 0, fmt.Errorf("%w: response EBI does not match %d", ErrMalformedIE, expectedEBI)
	}
	contextCause, err := contextCauses[0].Cause()
	if err != nil || contextCause.Value != CauseRequestAccepted {
		return nil, 0, fmt.Errorf("%w: bearer-context cause is not accepted", ErrMalformedIE)
	}
	return children, ebi, nil
}
