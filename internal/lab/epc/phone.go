package epc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// PhoneConfig describes a simulated phone with its eNodeB and MME. They reach
// already-running gateways from addresses that the gateways accept.
type PhoneConfig struct {
	MME     netip.Addr // S11 address of the simulated MME
	ENodeB  netip.Addr // S1-U address of the simulated eNodeB
	SGW     netip.Addr // S11 address of the SGW-C
	APN     string
	IMSI    string
	Timeout time.Duration // limit for each signalling step
}

// Phone is a simulated phone with a default bearer through both gateways.
type Phone struct {
	Address netip.Addr // assigned by the PGW-C

	config  PhoneConfig
	mme     *gtptransport.Endpoint
	enodeb  *net.UDPConn
	stop    context.CancelFunc
	sgw     netip.AddrPort
	control uint32         // SGW-C S11 TEID
	uplink  gtpv2.FTEID    // SGW-U S1-U tunnel
	access  netip.AddrPort // where the SGW-U listens
	teid    uint32         // our S1-U TEID
}

const (
	phoneEBI     = uint8(5)
	phoneRetry   = 500 * time.Millisecond
	phoneMMETEID = uint32(0x7a00_0002)
)

// AttachPhone sets up a default bearer the way an MME does for a phone: Create
// Session, then Modify Bearer with the eNodeB's tunnel.
func AttachPhone(ctx context.Context, config PhoneConfig) (*Phone, error) {
	p := &Phone{config: config, sgw: netip.AddrPortFrom(config.SGW, 2123), teid: rand.Uint32() | 1}
	lab := Config{
		MMEControl: netip.AddrPortFrom(config.MME, 2123), ENBUser: netip.AddrPortFrom(config.ENodeB, 2152),
		IMSI: config.IMSI, APN: config.APN, EBI: phoneEBI,
	}
	handler := &mmePeer{enodebIP: config.ENodeB, dedicated: make(map[uint8]uint32), ddn: make(chan uint8, 4)}
	var err error
	if p.mme, err = gtptransport.Listen(lab.MMEControl, handler.handle, gtptransport.DefaultConfig()); err != nil {
		return nil, fmt.Errorf("simulated MME: %w", err)
	}
	if p.enodeb, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(lab.ENBUser)); err != nil {
		_ = p.mme.Close()
		return nil, fmt.Errorf("simulated eNodeB: %w", err)
	}
	serve, stop := context.WithCancel(context.Background())
	p.stop = stop
	go func() { _ = p.mme.Serve(serve) }()

	// Without the answer to its request, a phone cannot release what it was given.
	if err := p.attach(context.WithoutCancel(ctx), lab, handler); err != nil {
		return nil, errors.Join(err, p.Detach())
	}
	return p, nil
}

func (p *Phone) attach(ctx context.Context, lab Config, handler *mmePeer) error {
	create, err := createRequest(lab, phoneMMETEID)
	if err != nil {
		return err
	}
	response, err := do(ctx, p.config.Timeout, p.mme, p.sgw, create)
	if err == nil {
		err = accepted(response)
	}
	if err != nil {
		return fmt.Errorf("Create Session: %w", err)
	}
	control, err := findFTEID(response.IEs, 0)
	if err != nil {
		return fmt.Errorf("Create Session response has no S11 tunnel: %w", err)
	}
	p.control = control.TEID
	handler.setSGWControlTEID(control.TEID)
	bearer, err := bearerChildren(response)
	if err != nil {
		return fmt.Errorf("Create Session response has no bearer: %w", err)
	}
	if p.uplink, err = findFTEID(bearer, 0); err != nil {
		return fmt.Errorf("Create Session response has no S1-U tunnel: %w", err)
	}
	p.access = netip.AddrPortFrom(p.uplink.IPv4, 2152)
	paa, ok := response.Find(gtpv2.IEPAA, 0)
	if !ok {
		return errors.New("Create Session response has no phone address")
	}
	if p.Address, err = paa.PAAIPv4(); err != nil {
		return fmt.Errorf("phone address: %w", err)
	}
	modify, err := modifyRequest(lab, control.TEID, p.teid)
	if err != nil {
		return err
	}
	response, err = do(ctx, p.config.Timeout, p.mme, p.sgw, modify)
	if err == nil {
		err = accepted(response)
	}
	if err != nil {
		return fmt.Errorf("Modify Bearer: %w", err)
	}
	return nil
}

// Detach releases the phone's session, if it has one, and its sockets.
func (p *Phone) Detach() error {
	defer func() {
		p.stop()
		_ = p.mme.Close()
		_ = p.enodeb.Close()
	}()
	if p.control == 0 {
		return nil
	}
	ebi, err := gtpv2.NewEBIIE(phoneEBI, 0)
	if err != nil {
		return err
	}
	response, err := do(context.Background(), p.config.Timeout, p.mme, p.sgw, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: p.control},
		IEs:    []gtpv2.IE{ebi},
	})
	if err == nil {
		err = accepted(response)
	}
	if err != nil {
		return fmt.Errorf("Delete Session: %w", err)
	}
	return nil
}

// Ping sends ICMP echo requests from the phone until target answers one.
func (p *Phone) Ping(ctx context.Context, target netip.Addr, timeout time.Duration) (time.Duration, error) {
	id, payload := uint16(rand.Uint32()), []byte("hyperion gateway check  ")
	echo := func(kind byte) []byte {
		message := append([]byte{kind, 0, 0, 0, 0, 0, 0, 1}, payload...)
		binary.BigEndian.PutUint16(message[4:6], id)
		binary.BigEndian.PutUint16(message[2:4], ipv4HeaderChecksum(message))
		return message
	}
	want := string(echo(0))
	return p.exchange(ctx, ipv4Packet(p.Address, target, 1, echo(8)), timeout, func(packet []byte) (bool, error) {
		source, protocol, body := ipv4Body(packet)
		return source == target && protocol == 1 && string(body) == want, nil
	})
}

// Lookup asks resolver, from the phone, for the address of name.
func (p *Phone) Lookup(ctx context.Context, resolver netip.Addr, name string, timeout time.Duration) (time.Duration, error) {
	parsed, err := dnsmessage.NewName(name)
	if err != nil {
		return 0, err
	}
	id, port := uint16(rand.Uint32()), uint16(49152+rand.IntN(16384))
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: parsed, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := query.Pack()
	if err != nil {
		return 0, err
	}
	packet, err := buildIPv4UDP(p.Address, resolver, port, 53, raw)
	if err != nil {
		return 0, err
	}
	return p.exchange(ctx, packet, timeout, func(packet []byte) (bool, error) {
		source, _, from, to, payload, err := parseIPv4UDP(packet)
		if err != nil || source != resolver || from != 53 || to != port {
			return false, nil
		}
		var parser dnsmessage.Parser
		header, err := parser.Start(payload)
		if err != nil || header.ID != id || !header.Response {
			return false, nil
		}
		if header.RCode != dnsmessage.RCodeSuccess {
			return true, fmt.Errorf("%s answered with %s", resolver, header.RCode)
		}
		return true, nil
	})
}

// exchange repeats one uplink packet until a downlink packet matches.
func (p *Phone) exchange(ctx context.Context, packet []byte, timeout time.Duration, match func([]byte) (bool, error)) (time.Duration, error) {
	buffer := make([]byte, 65_535)
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		sent := time.Now()
		if err := sendGPDU(p.enodeb, p.access, p.uplink.TEID, packet); err != nil {
			return 0, err
		}
		_ = p.enodeb.SetReadDeadline(sent.Add(phoneRetry))
		for {
			n, _, err := p.enodeb.ReadFromUDPAddrPort(buffer)
			if err != nil {
				var timedOut net.Error
				if errors.As(err, &timedOut) && timedOut.Timeout() {
					break
				}
				return 0, err
			}
			header, inner, err := gtpu.Parse(buffer[:n])
			if err != nil || header.MessageType != gtpu.MessageGPDU || header.TEID != p.teid {
				continue
			}
			if ok, err := match(inner); ok {
				return time.Since(sent), err
			}
		}
	}
	return 0, fmt.Errorf("no answer within %s", timeout)
}

func ipv4Packet(source, destination netip.Addr, protocol byte, body []byte) []byte {
	packet := make([]byte, 20, 20+len(body))
	packet[0], packet[8], packet[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(packet[2:4], uint16(20+len(body)))
	from, to := source.As4(), destination.As4()
	copy(packet[12:16], from[:])
	copy(packet[16:20], to[:])
	binary.BigEndian.PutUint16(packet[10:12], ipv4HeaderChecksum(packet))
	return append(packet, body...)
}

func ipv4Body(packet []byte) (source netip.Addr, protocol byte, body []byte) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return netip.Addr{}, 0, nil
	}
	header, total := int(packet[0]&15)*4, int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || total < header || total > len(packet) {
		return netip.Addr{}, 0, nil
	}
	return netip.AddrFrom4([4]byte(packet[12:16])), packet[9], packet[header:total]
}
