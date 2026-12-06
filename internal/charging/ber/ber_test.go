package ber

import (
	"bytes"
	"math"
	"testing"
)

// X.690 clause 8.3: minimal two's complement.
func TestIntegers(t *testing.T) {
	for _, tc := range []struct {
		value int64
		want  []byte
	}{{0, []byte{0}}, {127, []byte{0x7f}}, {128, []byte{0, 0x80}}, {256, []byte{1, 0}}, {-1, []byte{0xff}}, {-128, []byte{0x80}}, {-129, []byte{0xff, 0x7f}}} {
		got := Integer(tc.value)
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("Integer(%d) = %x", tc.value, got)
		}
		back, err := ParseInteger(got)
		if err != nil || back != tc.value {
			t.Fatalf("ParseInteger(%x) = %d %v", got, back, err)
		}
	}
	for _, value := range []uint64{0, 127, 128, 0xffffffff, math.MaxUint64} {
		back, err := ParseUnsigned(Unsigned(value))
		if err != nil || back != value {
			t.Fatalf("unsigned %d -> %d %v", value, back, err)
		}
	}
	if !bytes.Equal(Unsigned(0xffffffff), []byte{0, 0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("Unsigned(2^32-1) = %x", Unsigned(0xffffffff))
	}
}

func TestTagsLengthsAndNesting(t *testing.T) {
	long := bytes.Repeat([]byte{0xab}, 300)
	value := Constructed(ContextSpecific, 79, // X.690 8.1.2.4: high tag number
		Context(0, Integer(85)),
		ContextConstructed(4, Context(0, []byte{10, 0, 0, 1})),
		Context(7, []byte("internet")),
		Context(12, long),
		Constructed(Universal, TagSequence, Context(5, Integer(2))),
	)
	raw, err := Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw[:2], []byte{0xbf, 0x4f}) {
		t.Fatalf("high tag form %x", raw[:2])
	}
	if !bytes.Contains(raw, []byte{0xa4, 0x06, 0x80, 0x04, 10, 0, 0, 1}) || !bytes.Contains(raw, []byte{0x8c, 0x82, 0x01, 0x2c}) {
		t.Fatalf("encoding %x", raw[:40])
	}
	decoded, rest, err := Unmarshal(append(raw, 0x05, 0x00))
	if err != nil || len(rest) != 2 {
		t.Fatalf("unmarshal %v rest %x", err, rest)
	}
	again, err := Marshal(decoded)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("round trip differs")
	}
	if c, ok := decoded.Child(ContextSpecific, 12); !ok || !bytes.Equal(c.Content, long) {
		t.Fatal("long content lost")
	}
	for _, bad := range [][]byte{{0x30}, {0x30, 0x80, 0, 0}, {0x04, 0x05, 1}, {0x1f, 0x81, 0x81, 0x81, 0x81, 0x01, 0}} {
		if _, _, err := Unmarshal(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	oid, err := OID(1, 3, 6, 1, 4, 1, 65000, 1)
	if err != nil || !bytes.Equal(oid, []byte{0x2b, 6, 1, 4, 1, 0x83, 0xfb, 0x68, 1}) {
		t.Fatalf("OID %x %v", oid, err)
	}
}
