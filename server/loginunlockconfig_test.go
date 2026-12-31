package main

import (
	"strings"
	"testing"

	"hyperdrop/core/loginunlock"
)

func envIn(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoginUnlockConfigNeedsAllowPrivate(t *testing.T) {
	keys, err := loginUnlockConfig(false, envIn(map[string]string{loginUnlockDevKeysEnv: devKey(t)}))
	if err == nil || !strings.Contains(err.Error(), "HYPERDROP_ALLOW_PRIVATE=1") || keys != nil {
		t.Fatalf("development keys without HYPERDROP_ALLOW_PRIVATE: %v, %v", keys, err)
	}
	if _, err := loginUnlockKeys(false, envIn(map[string]string{loginUnlockDevKeysEnv: devKey(t)})); err == nil {
		t.Fatal("the key list accepted development keys without HYPERDROP_ALLOW_PRIVATE")
	}
}

func TestLoginUnlockConfigRefusesABadKey(t *testing.T) {
	for _, list := range []string{"not base64!", "c2hvcnQ=", devKey(t) + ",", devKey(t) + ",junk"} {
		_, err := loginUnlockConfig(false, envIn(map[string]string{loginUnlockDevKeysEnv: list, "HYPERDROP_ALLOW_PRIVATE": "1"}))
		if err == nil || !strings.Contains(err.Error(), loginUnlockDevKeysEnv) {
			t.Errorf("%q: %v, want an error naming the variable", list, err)
		}
	}
}

func TestLoginUnlockConfigWithNoKeys(t *testing.T) {
	for _, env := range []map[string]string{{}, {"HYPERDROP_ALLOW_PRIVATE": "1"}} {
		if keys, err := loginUnlockConfig(false, envIn(env)); keys != nil || err != nil {
			t.Fatalf("%v: %v, %v; want nil, nil", env, keys, err)
		}
	}
}

func TestLoginUnlockConfigReadsDevelopmentKeys(t *testing.T) {
	a, b := devKey(t), devKey(t)
	keys, err := loginUnlockConfig(false, envIn(map[string]string{loginUnlockDevKeysEnv: a + ", " + b, "HYPERDROP_ALLOW_PRIVATE": "1"}))
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v, %v; want two keys", keys, err)
	}
	all, err := loginUnlockKeys(false, envIn(map[string]string{loginUnlockDevKeysEnv: a, "HYPERDROP_ALLOW_PRIVATE": "1"}))
	if err != nil || len(all) < 1 || string(all[len(all)-1]) != string(keys[0]) {
		t.Fatalf("the key list does not end with the development key: %v, %v", all, err)
	}
}

// An official build takes no development keys, with the development switch
// or without it, and says so; with the variable unset it trusts the built-in
// keys as any build does.
func TestAnOfficialBuildTakesNoDevelopmentKeys(t *testing.T) {
	for _, env := range []map[string]string{
		{loginUnlockDevKeysEnv: devKey(t)},
		{loginUnlockDevKeysEnv: devKey(t), "HYPERDROP_ALLOW_PRIVATE": "1"},
		{loginUnlockDevKeysEnv: "junk", "HYPERDROP_ALLOW_PRIVATE": "1"},
	} {
		keys, err := loginUnlockConfig(true, envIn(env))
		if err == nil || !strings.Contains(err.Error(), "an official build takes no development unlock keys") ||
			!strings.Contains(err.Error(), loginUnlockDevKeysEnv) || keys != nil {
			t.Errorf("%v: %v, %v; want the official build's refusal", env, keys, err)
		}
		if _, err := loginUnlockKeys(true, envIn(env)); err == nil {
			t.Errorf("%v: the key list of an official build took development keys", env)
		}
	}
	keys, err := loginUnlockKeys(true, envIn(map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1"}))
	if err != nil || len(keys) != len(loginunlock.TrustedKeys) {
		t.Fatalf("an official build with no variable trusts %d keys, %v; want the %d built in", len(keys), err, len(loginunlock.TrustedKeys))
	}
}

// The serving process of an official build refuses to start with the
// variable set, on a development server as on a public one.
func TestAnOfficialBootRefusesDevelopmentKeys(t *testing.T) {
	was := official
	official = "true"
	t.Cleanup(func() { official = was })
	for _, env := range []map[string]string{
		{"HYPERDROP_ALLOW_PRIVATE": "1", "HYPERDROP_DATA": t.TempDir(), loginUnlockDevKeysEnv: devKey(t)},
		{"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7", "HYPERDROP_ALLOW_PRIVATE": "1", loginUnlockDevKeysEnv: devKey(t)},
	} {
		if _, err := resolveBoot(lookupIn(env)); err == nil || !strings.Contains(err.Error(), "an official build takes no development unlock keys") {
			t.Errorf("%v: %v, want the official build's refusal", env, err)
		}
	}
	bc, err := resolveBoot(lookupIn(map[string]string{"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7"}))
	if err != nil || len(bc.LoginUnlockKeys) != len(loginunlock.TrustedKeys) {
		t.Fatalf("an official server trusts %d keys, %v; want the %d built in", len(bc.LoginUnlockKeys), err, len(loginunlock.TrustedKeys))
	}
}

// A server trusts the built-in keys alone, and the development keys only
// with the development switch: set without it they refuse the start.
func TestBootReadsTheUnlockKeys(t *testing.T) {
	public := map[string]string{"HYPERDROP_DOMAIN": "hd.example.com", "HYPERDROP_IP": "203.0.113.7"}
	bc, err := resolveBoot(lookupIn(public))
	if err != nil || len(bc.LoginUnlockKeys) != len(loginunlock.TrustedKeys) {
		t.Fatalf("a public server trusts %d keys, %v; want the %d built in", len(bc.LoginUnlockKeys), err, len(loginunlock.TrustedKeys))
	}
	public[loginUnlockDevKeysEnv] = devKey(t)
	if _, err := resolveBoot(lookupIn(public)); err == nil || !strings.Contains(err.Error(), loginUnlockDevKeysEnv) ||
		!strings.Contains(err.Error(), "HYPERDROP_ALLOW_PRIVATE=1") {
		t.Fatalf("development keys on a public server: %v", err)
	}
	bc, err = resolveBoot(lookupIn(map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1", "HYPERDROP_DATA": t.TempDir(),
		loginUnlockDevKeysEnv: devKey(t)}))
	if err != nil || len(bc.LoginUnlockKeys) != len(loginunlock.TrustedKeys)+1 {
		t.Fatalf("a development server trusts %d keys, %v", len(bc.LoginUnlockKeys), err)
	}
}
