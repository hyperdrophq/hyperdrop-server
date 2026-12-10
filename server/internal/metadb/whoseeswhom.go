package metadb

import (
	"database/sql"
	"fmt"
	"time"
)

// WhoSeesWhom is the server setting that decides which accounts a person who
// is not an administrator sees and may grant to.
type WhoSeesWhom string

const (
	// WhoNobody: a person sees no account and may name no group.
	WhoNobody WhoSeesWhom = "nobody"
	// WhoGroup: two accounts see each other while they share an enabled
	// group other than Everyone.
	WhoGroup WhoSeesWhom = "group"
	// WhoEveryone: every account sees every other.
	WhoEveryone WhoSeesWhom = "everyone"
)

// whoSeesWhomSetting is the meta setting holding WhoSeesWhom. Absent means
// the question was never asked and reads as WhoNobody.
const whoSeesWhomSetting = "who_sees_whom"

// whoEveryoneLive and whoGroupLive are the SQL conditions true while who
// sees whom is everyone and group. They bind nothing.
const (
	whoEveryoneLive = `EXISTS (SELECT 1 FROM meta WHERE key = '` + settingPrefix + whoSeesWhomSetting + `' AND value = '` + string(WhoEveryone) + `')`
	whoGroupLive    = `EXISTS (SELECT 1 FROM meta WHERE key = '` + settingPrefix + whoSeesWhomSetting + `' AND value = '` + string(WhoGroup) + `')`
)

func validWhoSeesWhom(mode WhoSeesWhom) bool {
	return mode == WhoNobody || mode == WhoGroup || mode == WhoEveryone
}

// WhoSeesWhomSetting answers the server's who sees whom and whether it was
// ever written: absent answers (WhoNobody, false). A stored value that is no
// mode reads as WhoNobody.
func (db *DB) WhoSeesWhomSetting() (mode WhoSeesWhom, asked bool, err error) {
	err = db.read(func(tx *sql.Tx) error { mode, asked, err = whoSeesWhomTx(tx); return err })
	return mode, asked, err
}

func whoSeesWhomTx(tx *sql.Tx) (WhoSeesWhom, bool, error) {
	v, ok, err := settingTx(tx, whoSeesWhomSetting)
	if err != nil || !ok {
		return WhoNobody, false, err
	}
	if mode := WhoSeesWhom(v); validWhoSeesWhom(mode) {
		return mode, true, nil
	}
	return WhoNobody, true, nil
}

// SetWhoSeesWhom stores the server's who sees whom (ErrBadRequest for a
// value that is no mode) and writes a content row for every share holding a
// grant someone other than its owner added (recordSharesGrantedByOthers): a
// Shared with me row names such a granter only when the caller sees them, and
// an owner always. Setting the stored value again changes nothing. No grant's
// reach depends on the mode, so a change opens no share and closes none.
func (db *DB) SetWhoSeesWhom(mode WhoSeesWhom, now time.Time) error {
	if !validWhoSeesWhom(mode) {
		return fmt.Errorf("%w: who sees whom %q", ErrBadRequest, mode)
	}
	return db.commit(func(tx *sql.Tx) error {
		v, ok, err := settingTx(tx, whoSeesWhomSetting)
		if err != nil || (ok && v == string(mode)) {
			return err
		}
		if err := setMeta(tx, settingPrefix+whoSeesWhomSetting, string(mode)); err != nil {
			return err
		}
		return recordSharesGrantedByOthers(tx, now)
	})
}

// AnswerWhoSeesWhom is the question's Yes: in one transaction it sets who
// sees whom to WhoEveryone, with SetWhoSeesWhom's content rows, only while the
// setting still reads WhoNobody, and reports whether it did. A mode someone
// chose after the question is left as it is (changed false).
func (db *DB) AnswerWhoSeesWhom(now time.Time) (changed bool, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		changed = false
		mode, _, err := whoSeesWhomTx(tx)
		if err != nil || mode != WhoNobody {
			return err
		}
		if err := setMeta(tx, settingPrefix+whoSeesWhomSetting, string(WhoEveryone)); err != nil {
			return err
		}
		changed = true
		return recordSharesGrantedByOthers(tx, now)
	})
	return changed && err == nil, err
}

// askWhoSeesWhomTx is the question's mark, run by a create after it inserted
// its account: when the setting is absent and the server now holds exactly
// two accounts, it writes WhoNobody and answers true, so the admin is asked
// once. Any later create finds the setting written. Runs inside the create's
// write transaction, which serializes two creates.
func askWhoSeesWhomTx(tx *sql.Tx) (bool, error) {
	_, ok, err := settingTx(tx, whoSeesWhomSetting)
	if err != nil || ok {
		return false, err
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil {
		return false, err
	}
	if n != 2 {
		return false, nil
	}
	return true, setMeta(tx, settingPrefix+whoSeesWhomSetting, string(WhoNobody))
}

// recordSharesGrantedByOthers writes one content row for every share holding
// a grant, to a person or a group, that someone other than the share's owner
// added, in id order. Runs inside tx.
func recordSharesGrantedByOthers(tx *sql.Tx, now time.Time) error {
	_, err := recordGrantChanges(tx, now, `SELECT '`+grantAnyone+`', s.id, '`+grantChangeContent+`', 0, NULL
		FROM shares s WHERE EXISTS (SELECT 1 FROM share_user_grants ug WHERE ug.share_id = s.id AND ug.granted_by <> s.owner)
			OR EXISTS (SELECT 1 FROM share_group_grants gg WHERE gg.share_id = s.id AND gg.granted_by <> s.owner)
		ORDER BY s.id`)
	return err
}
