package metadb

import "hyperdrop/server/internal/volsecret"

// loginInfo separates the company-login seal's key from every other use of
// the volume secret.
const loginInfo = "hyperdrop-login-provider-v1"

// sealLogin seals value for the provider id: the provider id is the
// associated data, so a sealed column copied onto another provider's row
// does not open there.
func sealLogin(key *volsecret.Key, providerID string, value []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNoVolumeKey
	}
	return key.Seal(value, []byte(providerID))
}

// openLogin opens a value sealLogin sealed for the provider id, or answers
// volsecret.ErrUnreadable.
func openLogin(key *volsecret.Key, providerID string, sealed []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNoVolumeKey
	}
	return key.Open(sealed, []byte(providerID))
}
