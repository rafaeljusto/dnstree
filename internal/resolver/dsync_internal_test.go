package resolver

import (
	"testing"

	"codeberg.org/miekg/dns/rdata"
)

// FuzzParseDSYNC reads back every DSYNC the codec can write, whatever its
// type, scheme, port or target.
func FuzzParseDSYNC(f *testing.F) {
	f.Add(uint16(59), uint8(1), uint16(5359), "notify.example.")
	f.Add(uint16(62), uint8(0), uint16(0), ".")
	f.Add(uint16(65280), uint8(255), uint16(53), "a b.\x00.example.")
	f.Fuzz(func(t *testing.T, rrtype uint16, scheme uint8, port uint16, target string) {
		want := rdata.DSYNC{Type: rrtype, Scheme: scheme, Port: port, Target: target}
		got, ok := parseDSYNC(want.String())
		if !ok || got != want {
			t.Fatalf("%q read back as %+v (%t), want %+v", want.String(), got, ok, want)
		}
	})
}
