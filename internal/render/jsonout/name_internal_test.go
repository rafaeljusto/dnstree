package jsonout

import (
	"strings"
	"testing"
)

// FuzzSavedName holds octets to undoing savedName for any name, and savedName
// to writing nothing a terminal would act on.
func FuzzSavedName(f *testing.F) {
	for _, seed := range []string{"example.com.", `a\001b.`, "a\x01b.", `\`, `\\`, `\255`, "\xff\\032"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		saved := savedName(name)
		if strings.ContainsFunc(saved, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Fatalf("savedName(%q) = %q, which holds a byte that cannot be drawn", name, saved)
		}
		if got := octets(saved); got != name {
			t.Fatalf("octets(savedName(%q)) = %q via %q", name, got, saved)
		}
	})
}
