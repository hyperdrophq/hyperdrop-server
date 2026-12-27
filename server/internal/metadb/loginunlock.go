package metadb

// loginUnlockSetting is the server setting holding the company login unlock
// code (hyperdrop/core/loginunlock) an operator stored.
const loginUnlockSetting = "company-login-unlock"

// LoginUnlockCode answers the stored company login unlock code, "" for
// none. The code is stored as given: whoever reads it checks its signature
// and its domain.
func (db *DB) LoginUnlockCode() (string, error) {
	code, _, err := db.Setting(loginUnlockSetting)
	return code, err
}

// SetLoginUnlockCode stores the company login unlock code, replacing the
// one held.
func (db *DB) SetLoginUnlockCode(code string) error {
	return db.SetSetting(loginUnlockSetting, code)
}

// ClearLoginUnlockCode forgets the company login unlock code; with none
// stored it is not an error.
func (db *DB) ClearLoginUnlockCode() error {
	return db.DeleteSetting(loginUnlockSetting)
}
