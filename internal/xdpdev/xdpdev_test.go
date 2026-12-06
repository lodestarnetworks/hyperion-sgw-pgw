package xdpdev

import (
	"errors"
	"slices"
	"testing"
)

type fakeMap map[uint32]uint32

func (m fakeMap) Put(key, value any) error {
	m[*key.(*uint32)] = *value.(*uint32)
	return nil
}

func (m fakeMap) Delete(key any) error {
	delete(m, *key.(*uint32))
	return nil
}

type fakeProber map[int]error

func (p fakeProber) CanTransmit(ifindex int) (bool, error) {
	err, known := p[ifindex]
	return known && err == nil, err
}

// A veth's NDO_XMIT follows its peer, so a device that loses the capability
// must leave the devmap, and a failed probe must not leave it in.
func TestPortsTrackTransmitCapability(t *testing.T) {
	devmap := fakeMap{}
	prober := fakeProber{2: nil, 3: nil}
	ports, err := NewPorts(devmap, prober, false, []int{3, 2, 4, 3})
	if err != nil {
		t.Fatal(err)
	}
	if err := ports.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := ports.Targets(); !slices.Equal(got, []int{2, 3}) || len(devmap) != 2 || devmap[2] != 2 || devmap[3] != 3 {
		t.Fatalf("targets %v, devmap %v", got, devmap)
	}
	delete(prober, 2)
	prober[3] = errors.New("netlink timeout")
	prober[4] = nil
	if err := ports.Refresh(); err == nil {
		t.Fatal("probe failure not reported")
	}
	if got := ports.Targets(); !slices.Equal(got, []int{4}) || len(devmap) != 1 || devmap[4] != 4 {
		t.Fatalf("after change: targets %v, devmap %v", got, devmap)
	}
	if ports.ProbeFailures() != 1 {
		t.Fatalf("probe failures %d, want 1", ports.ProbeFailures())
	}
}

func TestGenericPortsNeedNoProbe(t *testing.T) {
	devmap := fakeMap{}
	ports, err := NewPorts(devmap, nil, true, []int{7, 5})
	if err != nil {
		t.Fatal(err)
	}
	if err := ports.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := ports.Targets(); !slices.Equal(got, []int{5, 7}) {
		t.Fatalf("targets %v", got)
	}
	if _, err := NewPorts(devmap, nil, false, []int{1}); err == nil {
		t.Fatal("native ports without a prober accepted")
	}
	if _, err := NewPorts(devmap, nil, true, []int{0}); err == nil {
		t.Fatal("ifindex 0 accepted")
	}
}
