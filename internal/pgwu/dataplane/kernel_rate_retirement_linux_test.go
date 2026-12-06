//go:build linux

package dataplane

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestKernelRateRetirement(t *testing.T) {
	if os.Getenv("SGW_NEXT_KERNEL_GTP_TEST") != "1" {
		t.Skip("requires a disposable guest with BPF privileges")
	}
	spec, err := loadPgwupolicy()
	if err != nil {
		t.Fatal(err)
	}
	rates := spec.Maps[pgwupolicyMapRateStates]
	rates.MaxEntries = 16
	rates.Flags |= unix.BPF_F_NO_PREALLOC
	m, err := ebpf.NewMap(rates)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	entries := []kernelPolicyRateEntry{
		{key: pgwupolicyRateKey{UeIp: 1, Bearer: 0, Direction: 0}},
		{key: pgwupolicyRateKey{UeIp: 1, Bearer: 0, Direction: 1}},
		{key: pgwupolicyRateKey{UeIp: 1, Bearer: 1, Direction: 0}},
		{key: pgwupolicyRateKey{UeIp: 1, Bearer: 1, Direction: 1}},
	}
	sibling := pgwupolicyRateKey{UeIp: 2}
	value := pgwupolicyRateValue{Revision: 7, QerId: 3}
	for _, key := range []pgwupolicyRateKey{entries[0].key, entries[2].key, entries[3].key, sibling} {
		if err := m.Update(&key, &value, ebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
	}
	// The missing second key may stop the batch before the dedicated UL
	// bucket. The retained dedicated DL and the other PDN must survive.
	retain := map[pgwupolicyRateKey]struct{}{entries[3].key: {}}
	for attempt := 0; attempt < 2; attempt++ {
		if err := removeKernelRateStates(m, entries, retain); err != nil {
			t.Fatalf("retire on attempt %d: %v", attempt, err)
		}
	}
	for i := 0; i < 3; i++ {
		var actual pgwupolicyRateValue
		if err := m.LookupWithFlags(&entries[i].key, &actual, ebpf.LookupLock); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("retired key %d returned %v", i, err)
		}
	}
	for _, key := range []pgwupolicyRateKey{entries[3].key, sibling} {
		var actual pgwupolicyRateValue
		if err := m.LookupWithFlags(&key, &actual, ebpf.LookupLock); err != nil || actual != value {
			t.Fatalf("retained key %v value=%+v error=%v", key, actual, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := removeKernelRateStates(m, entries, nil); err == nil {
		t.Fatal("invalid map accepted as a successful retirement")
	}
}
