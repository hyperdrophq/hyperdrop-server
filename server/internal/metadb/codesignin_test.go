package metadb

import "testing"

// Sign-in by typed code is off until an administrator turns it on, and a
// stored value other than the one "on" writes reads as off.
func TestCodeSignInIsOffUntilTurnedOn(t *testing.T) {
	db := openTest(t)
	on := func() bool {
		t.Helper()
		v, err := db.CodeSignInOn()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if on() {
		t.Fatal("a new volume allows sign-in by typed code")
	}
	if err := db.SetCodeSignIn(true); err != nil {
		t.Fatal(err)
	}
	if !on() {
		t.Fatal("sign-in by typed code is off after turning it on")
	}
	if err := db.SetCodeSignIn(false); err != nil {
		t.Fatal(err)
	}
	if on() {
		t.Fatal("sign-in by typed code is on after turning it off")
	}
	if err := db.SetSetting(codeSignInSetting, "yes"); err != nil {
		t.Fatal(err)
	}
	if on() {
		t.Fatal("a value the switch never writes reads as on")
	}
}
