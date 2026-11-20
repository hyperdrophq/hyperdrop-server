package metadb

// codeSignInSetting is the meta setting holding the administrator's switch
// that lets an app with no browser ask for a company sign-in confirmed by a
// typed code. Absent or any value but "1" reads as off.
const codeSignInSetting = "code_sign_in"

// CodeSignInOn reports whether an app may ask for a company sign-in
// confirmed by a typed code.
func (db *DB) CodeSignInOn() (bool, error) {
	v, ok, err := db.Setting(codeSignInSetting)
	return ok && v == "1", err
}

// SetCodeSignIn turns sign-in by typed code on or off.
func (db *DB) SetCodeSignIn(on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return db.SetSetting(codeSignInSetting, v)
}
