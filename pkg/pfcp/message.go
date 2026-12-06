package pfcp

import "fmt"

type Message struct {
	Header Header
	IEs    []IE
}

func ParseMessage(packet []byte) (Message, error) {
	header, payload, err := Parse(packet)
	if err != nil {
		return Message{}, err
	}
	if header.FollowOn || header.FrameLength != len(packet) {
		return Message{}, fmt.Errorf("%w: use ParseMessages for bundled PFCP data", ErrInvalidHeader)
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
		if len(packet) > 0 && !header.FollowOn {
			return nil, fmt.Errorf("%w: trailing message without Follow On flag", ErrInvalidHeader)
		}
		if len(packet) == 0 && header.FollowOn {
			return nil, fmt.Errorf("%w: Follow On flag without another message", ErrInvalidHeader)
		}
		if len(messages) > 16 {
			return nil, fmt.Errorf("%w: too many bundled PFCP messages", ErrInvalidHeader)
		}
	}
	return messages, nil
}

// MarshalBinary emits the 3GPP TS 29.244 section 7.2 header and IEs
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

func (m Message) Find(typ uint16) (IE, bool) {
	return FindIE(m.IEs, typ)
}
