package radius

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestPacketRoundTripAndAuthenticators(t *testing.T) {
	secret := []byte("s3cret")
	request := Packet{Code: CodeAccountingRequest, Identifier: 7, Attributes: []Attribute{
		Integer(AttrAcctStatusType, StatusStart), String(AttrAcctSessionID, "0123456789abcdef"),
		Address(AttrFramedIPAddress, netip.MustParseAddr("10.45.0.2")),
		IPv6Prefix(netip.MustParsePrefix("2001:db8:1:2::/64")),
		VSA(VSAChargingID, []byte{1, 2, 3, 4}), VSA(VSAIMSI, []byte("001010123456789")),
	}}
	raw, err := EncodeRequest(request, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRequest(raw, secret) || VerifyRequest(raw, []byte("other")) {
		t.Fatal("request authenticator")
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	if VerifyRequest(tampered, secret) {
		t.Fatal("tampered request verified")
	}
	decoded, err := Decode(raw)
	if err != nil || decoded.Identifier != 7 || len(decoded.Attributes) != len(request.Attributes) {
		t.Fatalf("decoded %+v %v", decoded, err)
	}
	if a, ok := decoded.Find(AttrVendorSpecific, VSAChargingID); !ok || !a.Equal([]byte{1, 2, 3, 4}) {
		t.Fatal("charging ID VSA lost")
	}
	if a, ok := decoded.Find(AttrFramedIPv6Prefix, 0); !ok || !a.Equal([]byte{0, 64, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2}) {
		t.Fatalf("IPv6 prefix %x", a.Value)
	}
	var authenticator [16]byte
	copy(authenticator[:], raw[4:20])
	response, err := EncodeResponse(Packet{Code: CodeAccountingResponse, Identifier: 7}, authenticator, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyResponse(response, authenticator, secret) || VerifyResponse(response, [16]byte{}, secret) {
		t.Fatal("response authenticator")
	}
	if _, err := Decode([]byte{4, 1, 0, 30, 0}); err == nil {
		t.Fatal("decoded a truncated packet")
	}
}

type fakeServer struct {
	t      *testing.T
	conn   *net.UDPConn
	secret []byte
	mu     sync.Mutex
	drop   int
	seen   []Packet
	wrong  bool
}

// startServer answers after dropping the first drop requests; wrong signs
// answers with another secret.
func startServer(t *testing.T, secret string, drop int, wrong bool) *fakeServer {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, conn: conn, secret: []byte(secret), drop: drop, wrong: wrong}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buffer[:n]...)
			if !VerifyRequest(raw, s.secret) {
				continue
			}
			packet, err := Decode(raw)
			if err != nil {
				continue
			}
			s.mu.Lock()
			s.seen = append(s.seen, packet)
			drop := s.drop > 0
			if drop {
				s.drop--
			}
			secret := s.secret
			if s.wrong {
				secret = []byte("not the secret")
			}
			s.mu.Unlock()
			if drop {
				continue
			}
			var authenticator [16]byte
			copy(authenticator[:], raw[4:20])
			response, _ := EncodeResponse(Packet{Code: CodeAccountingResponse, Identifier: packet.Identifier}, authenticator, secret)
			conn.WriteToUDPAddrPort(response, from)
		}
	}()
	return s
}

func (s *fakeServer) address() netip.AddrPort {
	return s.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (s *fakeServer) packets() []Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Packet(nil), s.seen...)
}

func delayOf(t *testing.T, p Packet) uint32 {
	t.Helper()
	a, ok := p.Find(AttrAcctDelayTime, 0)
	if !ok {
		t.Fatal("no Acct-Delay-Time")
	}
	return binary.BigEndian.Uint32(a.Value)
}

func build(delay time.Duration) []Attribute {
	return []Attribute{Integer(AttrAcctStatusType, StatusInterim), String(AttrAcctSessionID, "s1"), Integer(AttrAcctDelayTime, uint32(delay/time.Second))}
}

// RFC 2866 section 2: retransmit on timeout, with a new Identifier because
// Acct-Delay-Time changed (section 5.2).
func TestClientRetransmitsWithNewIdentifier(t *testing.T) {
	server := startServer(t, "secret", 1, false)
	client, err := NewClient(ClientConfig{Servers: []Server{{Address: server.address(), Secret: []byte("secret")}}, Timeout: 1100 * time.Millisecond, Attempts: 3, Sockets: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Send(context.Background(), time.Now(), build); err != nil {
		t.Fatal(err)
	}
	seen := server.packets()
	if len(seen) != 2 || seen[0].Identifier == seen[1].Identifier || delayOf(t, seen[1]) < 1 {
		t.Fatalf("attempts %+v", seen)
	}
	if stats := client.Stats(); stats.Retransmissions != 1 || stats.Responses != 1 || stats.Failovers != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// A silent server, or one answering with the wrong secret, fails over to the
// next; a dead server is skipped for a while.
func TestClientFailsOver(t *testing.T) {
	silent := startServer(t, "secret", 1<<30, false)
	impostor := startServer(t, "secret", 0, true)
	good := startServer(t, "other-secret", 0, false)
	client, err := NewClient(ClientConfig{Servers: []Server{
		{Address: silent.address(), Secret: []byte("secret")},
		{Address: impostor.address(), Secret: []byte("secret")},
		{Address: good.address(), Secret: []byte("other-secret")},
	}, Timeout: 100 * time.Millisecond, Attempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	index, err := client.Send(context.Background(), time.Now(), build)
	if err != nil || index != 2 {
		t.Fatalf("answered by %d: %v", index, err)
	}
	stats := client.Stats()
	if stats.Failovers != 2 || stats.BadResponses < 2 || stats.ServersUp != 1 {
		t.Fatalf("stats %+v", stats)
	}
	before := len(silent.packets())
	if index, err := client.Send(context.Background(), time.Now(), build); err != nil || index != 2 {
		t.Fatalf("second send by %d: %v", index, err)
	}
	if len(silent.packets()) != before {
		t.Fatal("a dead server was tried first again")
	}
}

func TestClientGivesUp(t *testing.T) {
	silent := startServer(t, "secret", 1<<30, false)
	client, err := NewClient(ClientConfig{Servers: []Server{{Address: silent.address(), Secret: []byte("secret")}}, Timeout: 50 * time.Millisecond, Attempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Send(context.Background(), time.Now(), build); err != ErrNoServer {
		t.Fatalf("send to a silent server: %v", err)
	}
	if _, err := NewClient(ClientConfig{Servers: []Server{{Address: silent.address()}}}); err == nil {
		t.Fatal("accepted a server without a secret")
	}
}

// Ported from the Start/Stop-only client (internal/pgwc/radius): with
// attributes that do not change (no Acct-Delay-Time), a retransmission is
// the same datagram from the same socket (RFC 2866 section 3); an answer
// signed with another secret, or a properly signed answer to an earlier,
// acknowledged request, is ignored; a new request takes a new Identifier.
func TestRetransmissionsStayIdenticalAndInvalidAnswersAreIgnored(t *testing.T) {
	collector, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	secret := []byte("private fixture secret")
	client, err := NewClient(ClientConfig{Servers: []Server{{Address: collector.LocalAddr().(*net.UDPAddr).AddrPort(), Secret: secret}},
		Timeout: 150 * time.Millisecond, Attempts: 2, Sockets: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	read := func() ([]byte, *net.UDPAddr) {
		t.Helper()
		var p [4096]byte
		_ = collector.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := collector.ReadFromUDP(p[:])
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), p[:n]...), addr
	}
	respond := func(request []byte, addr *net.UDPAddr, secret []byte) {
		t.Helper()
		var authenticator [16]byte
		copy(authenticator[:], request[4:20])
		raw, err := EncodeResponse(Packet{Code: CodeAccountingResponse, Identifier: request[1]}, authenticator, secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := collector.WriteToUDP(raw, addr); err != nil {
			t.Fatal(err)
		}
	}
	session := func(status uint32) func(time.Duration) []Attribute {
		return func(time.Duration) []Attribute {
			return []Attribute{Integer(AttrAcctStatusType, status), String(AttrAcctSessionID, "0123456789abcdef0123456789abcdef"), String(AttrNASIdentifier, "test-pgw")}
		}
	}
	result := make(chan error, 1)
	go func() { _, err := client.Send(context.Background(), time.Now(), session(StatusStart)); result <- err }()
	first, addr := read()
	respond(first, addr, []byte("incorrect secret"))
	retry, other := read()
	if !bytes.Equal(first, retry) || addr.String() != other.String() {
		t.Fatal("an invalid answer was accepted or the retransmission changed")
	}
	respond(retry, other, secret)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := client.Send(context.Background(), time.Now(), session(StatusStop)); result <- err }()
	stop, endpoint := read()
	if stop[1] == first[1] {
		t.Fatal("a new request reused the acknowledged Identifier")
	}
	respond(first, endpoint, secret) // stale but properly signed
	if again, _ := read(); !bytes.Equal(stop, again) {
		t.Fatal("the Stop was not retransmitted unchanged")
	}
	if err := <-result; !errors.Is(err, ErrNoServer) {
		t.Fatalf("unanswered Stop: %v", err)
	}
	if stats := client.Stats(); stats.Responses != 1 || stats.Failures != 1 || stats.BadResponses < 2 {
		t.Fatalf("stats %+v", stats)
	}
}

// Ported from the Start/Stop-only client: octets past Length are padding;
// a short packet, another code or Identifier, and a malformed attribute are
// refused (RFC 2865 sections 3 and 5).
func TestResponseLengthAndAuthenticator(t *testing.T) {
	var authenticator [16]byte
	secret := []byte("test")
	ack, err := EncodeResponse(Packet{Code: CodeAccountingResponse, Identifier: 7}, authenticator, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !validResponse(append(bytes.Clone(ack), 0), 7, authenticator, secret) {
		t.Fatal("a valid padded response was refused")
	}
	for _, bad := range [][]byte{ack[:19], append([]byte{CodeAccountingRequest}, ack[1:]...)} {
		if validResponse(bad, 7, authenticator, secret) {
			t.Fatal("an invalid response was accepted")
		}
	}
	if validResponse(ack, 8, authenticator, secret) {
		t.Fatal("a response to another Identifier was accepted")
	}
	// Signed correctly, so only the attribute check can refuse it.
	malformed := append([]byte{CodeAccountingResponse, 7, 0, 23}, make([]byte, 16)...)
	malformed = append(malformed, AttrVendorSpecific, 0, 0)
	sum := md5.Sum(append(bytes.Clone(malformed), secret...))
	copy(malformed[4:20], sum[:])
	if validResponse(malformed, 7, authenticator, secret) {
		t.Fatal("an invalid attribute length was accepted")
	}
}
