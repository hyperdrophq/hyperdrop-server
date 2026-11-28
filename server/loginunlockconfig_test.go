package main

import (
	"strings"
	"testing"
)

func envIn(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoginUnlockConfigNeedsAllowPrivate(t *testing.T) {
	keys, err := loginUnlockConfig(envIn(map[string]string{loginUnlockDevKeysEnv: devKey(t)}))
	if err == nil || !strings.Contains(err.Error(), "HYPERDROP_ALLOW_PRIVATE=1") || keys != nil {
		t.Fatalf("development keys without HYPERDROP_ALLOW_PRIVATE: %v, %v", keys, err)
	}
	if _, err := loginUnlockKeys(envIn(map[string]string{loginUnlockDevKeysEnv: devKey(t)})); err == nil {
		t.Fatal("the key list accepted development keys without HYPERDROP_ALLOW_PRIVATE")
	}
}

func TestLoginUnlockConfigRefusesABadKey(t *testing.T) {
	for _, list := range []string{"not base64!", "c2hvcnQ=", devKey(t) + ",", devKey(t) + ",junk"} {
		_, err := loginUnlockConfig(envIn(map[string]string{loginUnlockDevKeysEnv: list, "HYPERDROP_ALLOW_PRIVATE": "1"}))
		if err == nil || !strings.Contains(err.Error(), loginUnlockDevKeysEnv) {
			t.Errorf("%q: %v, want an error naming the variable", list, err)
		}
	}
}

func TestLoginUnlockConfigWithNoKeys(t *testing.T) {
	for _, env := range []map[string]string{{}, {"HYPERDROP_ALLOW_PRIVATE": "1"}} {
		if keys, err := loginUnlockConfig(envIn(env)); keys != nil || err != nil {
			t.Fatalf("%v: %v, %v; want nil, nil", env, keys, err)
		}
	}
}

func TestLoginUnlockConfigReadsDevelopmentKeys(t *testing.T) {
	a, b := devKey(t), devKey(t)
	keys, err := loginUnlockConfig(envIn(map[string]string{loginUnlockDevKeysEnv: a + ", " + b, "HYPERDROP_ALLOW_PRIVATE": "1"}))
	if err != nil || len(keys) != 2 {
		t.Fatalf("%v, %v; want two keys", keys, err)
	}
	all, err := loginUnlockKeys(envIn(map[string]string{loginUnlockDevKeysEnv: a, "HYPERDROP_ALLOW_PRIVATE": "1"}))
	if err != nil || len(all) < 1 || string(all[len(all)-1]) != string(keys[0]) {
		t.Fatalf("the key list does not end with the development key: %v, %v", all, err)
	}
}
