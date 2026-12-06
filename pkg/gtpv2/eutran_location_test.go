package gtpv2

import (
	"bytes"
	"testing"
)

func TestInitialEUTRANLocationEncoding(t *testing.T) {
	// Two synthetic PLMNs exercise both MNC widths and independent identities.
	tai := []byte{0x00, 0xf1, 0x10, 0x32, 0x41}
	ecgi := []byte{0x00, 0x11, 0x20, 0x0a, 0x9b, 0x73, 0x24}
	with := func(kind byte, fields ...[]byte) []byte {
		result := []byte{kind}
		for _, field := range fields {
			result = append(result, field...)
		}
		return result
	}
	noTAC := []byte{0x00, 0xf1, 0x10, 0, 0}
	reservedTAC := []byte{0x00, 0xf1, 0x10, 0xff, 0xfe}
	noECI := []byte{0x00, 0x11, 0x20, 0, 0, 0, 0}
	spares := bytes.Clone(ecgi)
	spares[3] |= 0xf0
	unknownPLMN := bytes.Repeat([]byte{0xff}, 5)
	for _, tc := range []struct {
		name     string
		in, want []byte
	}{
		{"area", with(8, tai), with(128, tai)},
		{"cell", with(16, ecgi), with(129, ecgi)},
		{"area and cell", with(24, tai, ecgi), with(130, tai, ecgi)},
		{"cell spares", with(16, spares), with(129, ecgi)},
		{"unavailable cell", with(24, tai, noECI), with(128, tai)},
		{"unavailable area", with(24, noTAC, ecgi), with(129, ecgi)},
		{"unavailable area PLMN", with(24, unknownPLMN, ecgi), with(129, ecgi)},
		{"reserved area", with(8, reservedTAC), nil},
		{"no evidence", with(24, noTAC, noECI), nil},
		{"eNodeB only", with(64, make([]byte, 6)), nil},
		{"other location types", with(72, tai, make([]byte, 6)), nil},
		{"incomplete combined context", with(24, tai), nil},
		{"future extension", with(8, tai, []byte{0}), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := bytes.Clone(tc.in)
			got := (IE{Type: IEULI, Value: input}).InitialEUTRANLocation()
			if !bytes.Equal(got, tc.want) || !bytes.Equal(input, tc.in) {
				t.Fatal("encoded geographic value or original GTP IE incorrect")
			}
		})
	}
}
