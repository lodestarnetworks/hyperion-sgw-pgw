package gx

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
)

func TestStalledPCRFClosesAssociationAndReleasesWriters(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	conn, err := diam.NewConn(&peerStream{Conn: raw, timeout: 50 * time.Millisecond}, "private-peer", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lost := conn.(diam.CloseNotifier).CloseNotify()
	tr := transport{conn: conn, pending: make(map[uint32]pending)}
	// Leave the peer open without reading its side. Concurrent CCR and watchdog
	// writes must unblock on the first incomplete frame.
	const requests = 8
	errs := make(chan error, requests+1)
	for range requests {
		go func() {
			_, err := tr.exchange(context.Background(), diam.NewRequest(diam.CreditControl, application, nil))
			errs <- err
		}()
	}
	go func() {
		_, err := diam.NewRequest(diam.DeviceWatchdog, 0, nil).WriteTo(conn)
		errs <- err
	}()
	timeout := time.After(2 * time.Second)
	for range requests + 1 {
		select {
		case err := <-errs:
			if err == nil {
				t.Fatal("incomplete Diameter frame reported success")
			}
		case <-timeout:
			t.Fatal("stalled peer held a Diameter writer")
		}
	}
	select {
	case <-lost:
	case <-timeout:
		t.Fatal("association remained active after its write timed out")
	}
	if len(tr.pending) != 0 {
		t.Fatal("unreleased PCRF requests")
	}
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("peer did not observe the closed association: n=%d err=%v", n, err)
	}
}
