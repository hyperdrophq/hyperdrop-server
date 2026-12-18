package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"

	"hyperdrop/core/loginunlock"
)

// loginUnlockDevKeysEnv names extra public keys a development server
// accepts on a company login unlock code: comma-separated base64 Ed25519
// public keys.
const loginUnlockDevKeysEnv = "HYPERDROP_COMPANY_LOGIN_DEV_KEYS"

// loginUnlockConfig reads the development keys of the company login unlock
// code through get: nil when the variable is unset. They accept a code no
// release key signed, so an official build (main.official) takes none: with
// the variable set it answers an error, whatever else is set. On any other
// build the variable set without HYPERDROP_ALLOW_PRIVATE=1 is an error, as
// is an entry that is not a base64 Ed25519 public key.
func loginUnlockConfig(officialBuild bool, get func(string) string) ([]ed25519.PublicKey, error) {
	list := get(loginUnlockDevKeysEnv)
	if list == "" {
		return nil, nil
	}
	if officialBuild {
		return nil, errors.New(loginUnlockDevKeysEnv + " is set, and an official build takes no development unlock keys: unset it")
	}
	if get("HYPERDROP_ALLOW_PRIVATE") != "1" {
		return nil, errors.New(loginUnlockDevKeysEnv + " accepts a company login unlock code no release key signed, " +
			"so it is honoured only on a development server: set HYPERDROP_ALLOW_PRIVATE=1 or unset it")
	}
	var encoded []string
	for k := range strings.SplitSeq(list, ",") {
		encoded = append(encoded, strings.TrimSpace(k))
	}
	keys, err := loginunlock.Keys(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", loginUnlockDevKeysEnv, err)
	}
	return keys, nil
}

// loginUnlockKeys are the keys a company login unlock code may be signed
// by: loginunlock.TrustedKeys, then, on a build that is not official, the
// development keys get names (loginUnlockConfig).
func loginUnlockKeys(officialBuild bool, get func(string) string) ([]ed25519.PublicKey, error) {
	keys, err := loginunlock.Keys(loginunlock.TrustedKeys)
	if err != nil {
		return nil, err
	}
	dev, err := loginUnlockConfig(officialBuild, get)
	if err != nil {
		return nil, err
	}
	return append(keys, dev...), nil
}

// operatorUnlockKeys is loginUnlockKeys of this build over the process
// environment, for the operator commands.
func operatorUnlockKeys() ([]ed25519.PublicKey, error) {
	return loginUnlockKeys(official == "true", os.Getenv)
}
