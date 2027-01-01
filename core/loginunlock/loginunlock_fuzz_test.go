package loginunlock

import (
	"errors"
	"testing"
	"time"
)

// A code reaches the server from an operator's terminal and from its own
// settings. Open never panics on one, every refusal is ErrMalformed or
// ErrUntrusted, and a code it accepts is byte for byte the code the key mints
// for the answered statement, so no second spelling of a code unlocks.
func FuzzOpen(f *testing.F) {
	priv, keys := testKey(7)
	valid, err := Mint(priv, "demo.example.com", issuedDay)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(sealed(priv, "hyperdrop company login unlock\nversion 1\ndomain demo.example.com\nissued 2026-11-28\nexpires 2027-01-01\n"))
	f.Add(sealed(priv, "hyperdrop company login unlock\nversion 1\ndomain Demo.example.com.\nissued 2026-11-28\n"))
	for name, code := range malformedCodes(priv) {
		if name != "5 MB" {
			f.Add(code)
		}
	}
	f.Fuzz(func(t *testing.T, code string) {
		st, err := Open(code, keys)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrUntrusted) {
				t.Fatalf("Open refuses with %v", err)
			}
			if st != (Statement{}) {
				t.Fatalf("a refusal answers %+v", st)
			}
			return
		}
		if len(code) > maxCodeLen {
			t.Fatalf("opened %d bytes, over the cap", len(code))
		}
		if st.Domain == "" || st.Domain != NormalDomain(st.Domain) {
			t.Fatalf("opened the domain %q", st.Domain)
		}
		day, err := time.Parse(dayLayout, st.Issued)
		if err != nil {
			t.Fatalf("opened the day %q: %v", st.Issued, err)
		}
		again, err := Mint(priv, st.Domain, day)
		if err != nil {
			t.Fatalf("opened what cannot be minted: %v", err)
		}
		if again != code {
			t.Fatalf("opened %q, the key mints %q for %+v", code, again, st)
		}
	})
}
