package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// TokenHash is what the database keeps of a bearer token.
func TokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// MaxTokensPerAccount bounds an account's device tokens. Past it a mint
// signs out the account's least recently used devices, so a loop of logins
// cannot grow the database without bound or slow every request the account
// makes, each of which reads all its tokens. A variable so a test can lower
// it.
var MaxTokensPerAccount = 200

// MaxLabelBytes bounds a device label; a longer one is cut at a character
// boundary.
const MaxLabelBytes = 128

// ClampLabel is label as a token row stores it (clampLabel).
func ClampLabel(label string) string { return clampLabel(label) }

// clampLabel cuts label to MaxLabelBytes without splitting a character.
func clampLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, label)
	if len(label) <= MaxLabelBytes {
		return label
	}
	cut := MaxLabelBytes
	for cut > 0 && !utf8.RuneStart(label[cut]) {
		cut--
	}
	return label[:cut]
}

// insertToken stores a new device token and answers the raw credential, the
// only moment it exists. The id is a global primary key, so it is wide enough
// that two mints cannot collide. keep names tokens the account's trim must
// not sign out (trimTokens).
func insertToken(tx *sql.Tx, name, label string, now time.Time, keep ...string) (string, error) {
	return insertTokenCreatedAt(tx, name, label, secs(now), now, keep...)
}

// insertTokenCreatedAt is insertToken recording createdAt verbatim, the
// account's trim judging at now.
func insertTokenCreatedAt(tx *sql.Tx, name, label string, createdAt, now time.Time, keep ...string) (string, error) {
	raw, id, err := insertTokenRow(tx, name, label, createdAt)
	if err != nil {
		return "", err
	}
	return raw, trimTokens(tx, name, now, append(keep, id))
}

// insertTokenRow stores a new device token created at createdAt and answers
// its raw credential and its id. It never trims the account: a caller that
// must not sign another device out (MintDesktopSignIn) uses it directly.
func insertTokenRow(tx *sql.Tx, name, label string, createdAt time.Time) (raw, id string, err error) {
	if err := refuseSignInOff(tx, name); err != nil {
		return "", "", err
	}
	raw, id = "hd_u_"+randomHex(32), randomHex(8)
	if _, err := tx.Exec(`INSERT INTO tokens(id, username, sha256, label, created_at) VALUES(?, ?, ?, ?, ?)`,
		id, name, TokenHash(raw), clampLabel(label), toNS(createdAt)); err != nil {
		return "", "", err
	}
	return raw, id, nil
}

// trimTokens brings the account back to MaxTokensPerAccount sign-ins.
// Past it, it first deletes every sign-in of the account that has ended at
// now (Token.Ended's rule, the rows PruneEndedTokens, PruneWebSessions and
// PruneAgentConnections delete), so no live device goes while an ended row
// remains. It then signs out the least recently used tokens still past the
// cap, never one keep names and never one that signed in a computer by
// phone, a web session or an agent connection still listed (via_token):
// deleting it would detach those from the cascade that revokes them with it
// (RevokeTokenCascade), so the next least recently used token goes instead.
func trimTokens(tx *sql.Tx, name string, now time.Time, keep []string) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE username = ?`, name).Scan(&n); err != nil {
		return err
	}
	if n <= MaxTokensPerAccount {
		return nil
	}
	ended, err := queryStrings(tx, `SELECT id FROM tokens WHERE username = ?1 AND (
		(kind IS NULL AND expires_at IS NOT NULL AND expires_at <= ?2)
		OR (kind = ?3 AND (idle_until IS NULL OR idle_until <= ?2 OR expires_at IS NULL OR expires_at <= ?2))
		OR (kind = ?4 AND (idle_until <= ?2 OR expires_at <= ?2 OR (sign_in_method = ?5 AND via_token IS NULL))))`,
		name, toNS(now), TokenKindWeb, TokenKindAgent, SignInMethodApproved)
	if err != nil {
		return err
	}
	for _, id := range ended {
		if slices.Contains(keep, id) {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE id = ?`, id); err != nil {
			return err
		}
		n--
	}
	if n <= MaxTokensPerAccount {
		return nil
	}
	ids, err := queryStrings(tx, `SELECT id FROM tokens AS t WHERE username = ?
		AND NOT EXISTS (SELECT 1 FROM tokens AS d WHERE d.username = t.username AND d.via_token = t.id
			AND (d.sign_in_method = ? OR d.kind IN (?, ?)))
		ORDER BY coalesce(last_used_at, created_at), id`, name, SignInMethodPhone, TokenKindWeb, TokenKindAgent)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if n <= MaxTokensPerAccount {
			break
		}
		if slices.Contains(keep, id) {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE id = ?`, id); err != nil {
			return err
		}
		n--
	}
	return nil
}

func (db *DB) MintToken(name, label string) (raw string, err error) {
	return db.MintTokenCreatedAt(name, label, secs(time.Now()))
}

// MintTokenCreatedAt is MintToken recording createdAt as the token's
// sign-in time.
func (db *DB) MintTokenCreatedAt(name, label string, createdAt time.Time) (raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		raw, err = insertTokenCreatedAt(tx, name, label, createdAt, time.Now())
		return err
	})
	return
}

// MintTokenIfPasswordIs mints a token only if the account's password hash
// still equals the one the caller authenticated against moments ago, and the
// second factor (if enrolled) accepts code. Login uses it so a password
// change between Authenticate and the mint cannot be raced.
func (db *DB) MintTokenIfPasswordIs(name, label, passwordHash, code string, now time.Time) (raw string, err error) {
	return db.mintIfPasswordIs(name, passwordHash, code, now, func(tx *sql.Tx) (string, error) {
		return insertToken(tx, name, label, now)
	})
}

// mintIfPasswordIs runs mint inside the transaction that checks the
// account's password hash is still passwordHash and its second factor (if
// enrolled) accepts code, the guarded mint every sign-in shares. A sign-in
// leaves the account's unspent invite alone.
func (db *DB) mintIfPasswordIs(name, passwordHash, code string, now time.Time, mint func(tx *sql.Tx) (string, error)) (raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		u, err := scanUser(tx, name)
		if err != nil {
			return err
		}
		if u.PasswordHash != passwordHash {
			return ErrBadCredentials
		}
		if err := db.checkSecondFactor(tx, &u, code, now); err != nil {
			return err
		}
		raw, err = mint(tx)
		return err
	})
	return
}

// UserByToken resolves a bearer token, never a web session: a web row holds
// a different hash of its value (WebSessionHash), and a row of kind 'web' is
// refused whatever it holds. A token whose end (expires_at) has passed is
// deleted and answers ErrBadCredentials, like an unknown one. The token's
// last-used stamp moves at most once an hour, so a busy client does not
// write on every request. The token row and the user are read together in
// one transaction. client is this request's X-HyperDrop-Client header,
// parsed; a non-empty value that differs from the row is written onto the
// token.
func (db *DB) UserByToken(raw string, client ClientInfo) (User, error) {
	return db.userByToken(raw, client, time.Now())
}

// userByToken is UserByToken at now.
func (db *DB) userByToken(raw string, client ClientInfo, now time.Time) (User, error) {
	h := TokenHash(raw)
	var u User
	var lastUsed, expires sql.NullInt64
	var storedVersion string
	ended := false
	err := db.read(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT username, last_used_at, client_version, expires_at FROM tokens WHERE sha256 = ? AND kind IS NOT ?`,
			h, TokenKindWeb).Scan(&name, &lastUsed, &storedVersion, &expires); err != nil {
			return err
		}
		if expires.Valid && !now.Before(fromNS(expires.Int64)) {
			ended = true
			return nil
		}
		var err error
		u, err = scanUser(tx, name)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrUserNotFound) {
		return User{}, ErrBadCredentials
	}
	if err != nil {
		return User{}, err
	}
	if ended {
		_ = db.write(func(tx *sql.Tx) error {
			_, err := tx.Exec(`DELETE FROM tokens WHERE sha256 = ? AND kind IS NULL AND expires_at <= ?`, h, toNS(now))
			return err
		})
		return User{}, ErrBadCredentials
	}
	if !u.Active(now) {
		return User{}, ErrInactive
	}
	use := useAt(now, lastUsed, storedVersion, client)
	if use.due() {
		// Best-effort bookkeeping, in one write transaction.
		_ = db.write(func(tx *sql.Tx) error { return use.record(tx, h) })
	}
	patchToken(&u, h, use.apply)
	return u, nil
}

// tokenUse is what a lookup records of a token's use, UserByToken's and
// UserByWebSession's alike: the last-used stamp, moved at most once per
// lastUsedGranularity, and the client header when it names another version
// than the row holds.
type tokenUse struct {
	stamp     bool
	at        int64
	newClient bool
	client    ClientInfo
}

// useAt is the use a lookup at now records of a row last used at lastUsed
// from storedVersion, by a request that named client.
func useAt(now time.Time, lastUsed sql.NullInt64, storedVersion string, client ClientInfo) tokenUse {
	return tokenUse{
		stamp:     !lastUsed.Valid || now.Sub(fromNS(lastUsed.Int64)) > lastUsedGranularity,
		at:        toNS(secs(now)),
		newClient: !client.Empty() && client.Version != storedVersion,
		client:    client,
	}
}

// due reports whether the use has anything to write.
func (t tokenUse) due() bool { return t.stamp || t.newClient }

// record writes the use onto the row whose hash is hash. Runs inside tx.
func (t tokenUse) record(tx *sql.Tx, hash string) error {
	if t.stamp {
		if _, err := tx.Exec(`UPDATE tokens SET last_used_at = ? WHERE sha256 = ?`, t.at, hash); err != nil {
			return err
		}
	}
	if t.newClient {
		if _, err := tx.Exec(`UPDATE tokens SET client_version = ?, client_platform = ? WHERE sha256 = ?`,
			t.client.Version, t.client.Platform, hash); err != nil {
			return err
		}
	}
	return nil
}

// apply is record on a row already read.
func (t tokenUse) apply(tok *Token) {
	if t.stamp {
		tok.LastUsedAt = fromNS(t.at)
	}
	if t.newClient {
		tok.ClientVersion, tok.ClientPlatform = t.client.Version, t.client.Platform
	}
}

// patchToken runs change on u's token row whose hash is hash and answers
// the row, zero when u holds none.
func patchToken(u *User, hash string, change func(*Token)) Token {
	for i := range u.Tokens {
		if u.Tokens[i].SHA256 == hash {
			change(&u.Tokens[i])
			return u.Tokens[i]
		}
	}
	return Token{}
}

// ErrNoSuchToken is a revoke naming no token of the account.
var ErrNoSuchToken = &namedError{msg: "no such device token", is: ErrNotFound}

// RevokeToken deletes one of the account's tokens, answering ErrNoSuchToken
// when tokenID names none of them, another account's included.
func (db *DB) RevokeToken(name, tokenID string) error {
	return db.write(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM tokens WHERE username = ? AND id = ?`, name, tokenID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoSuchToken
		}
		return nil
	})
}

// RevokeTokenCascade deletes one of the account's tokens together with the
// tokens it approved (via_token), followed transitively, in one transaction,
// and answers every id it deleted, tokenID first. A dependent signed in by
// phone (sign_in_method 'phone'), a web session or an agent connection
// always goes, and the walk continues through it. Any other dependent, a phone linked through Sign In
// a Phone, goes only when its id is in alsoLinked, and the walk continues
// through it only then; an id in alsoLinked that the walk does not reach is
// ignored. Every id is collected before any row is deleted, because a delete
// clears via_token on the rows it approved. The walk reads only the
// account's own tokens and visits each at most once, so a via_token cycle
// ends it. ErrNoSuchToken when tokenID names none of the account's tokens,
// another account's included.
func (db *DB) RevokeTokenCascade(name, tokenID string, alsoLinked []string) (revoked []string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE username = ? AND id = ?`, name, tokenID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNoSuchToken
		}
		listed := make(map[string]bool, len(alsoLinked))
		for _, id := range alsoLinked {
			listed[id] = true
		}
		seen := map[string]bool{tokenID: true}
		ids := []string{tokenID}
		for i := 0; i < len(ids); i++ {
			rows, err := tx.Query(`SELECT id, coalesce(kind, ''), coalesce(sign_in_method, '') FROM tokens
				WHERE username = ? AND via_token = ?`, name, ids[i])
			if err != nil {
				return err
			}
			var id, kind, method string
			if err := eachRow(rows, func() error {
				if err := rows.Scan(&id, &kind, &method); err != nil {
					return err
				}
				if seen[id] {
					return nil
				}
				seen[id] = true
				if method == SignInMethodPhone || kind == TokenKindWeb || kind == TokenKindAgent || listed[id] {
					ids = append(ids, id)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		for _, id := range ids {
			if _, err := tx.Exec(`DELETE FROM tokens WHERE username = ? AND id = ?`, name, id); err != nil {
				return err
			}
		}
		revoked = ids
		return nil
	})
	if err != nil {
		return nil, err
	}
	return revoked, nil
}

// TokenLive reports whether tokenID is still one of account name's tokens
// at now, and its kind, as TokenHolder judges it. It writes nothing.
func (db *DB) TokenLive(name, tokenID string, now time.Time) (kind string, live bool, err error) {
	holder, kind, live, err := db.TokenHolder(tokenID, now)
	if err != nil || !live || holder != name {
		return "", false, err
	}
	return kind, true, nil
}

// TokenHolder reports whether tokenID is a live token at now, the account
// it belongs to and its kind: a device token while its row exists and
// before its end when it has one (expires_at), a web session while it is
// also inside its idle and absolute limits, and either only while the
// account is active. One lookup by the tokens table's key; it writes
// nothing.
func (db *DB) TokenHolder(tokenID string, now time.Time) (name, kind string, live bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var idle, expires, accountExpires sql.NullInt64
		var disabled bool
		err := tx.QueryRow(`SELECT t.username, coalesce(t.kind, ''), t.idle_until, t.expires_at, u.disabled, u.account_expires_at
			FROM tokens t JOIN users u ON u.username = t.username WHERE t.id = ?`, tokenID).
			Scan(&name, &kind, &idle, &expires, &disabled, &accountExpires)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		u := User{Disabled: disabled, AccountExpiresAt: fromNSPtr(accountExpires)}
		live = u.Active(now)
		if kind == TokenKindWeb {
			live = live && idle.Valid && expires.Valid && now.Before(fromNS(idle.Int64)) && now.Before(fromNS(expires.Int64))
		} else if expires.Valid {
			live = live && now.Before(fromNS(expires.Int64))
		}
		return nil
	})
	if err != nil || !live {
		return "", "", false, err
	}
	return name, kind, true, nil
}

// tokenLineageHops bounds the chain TokenLineageRoot follows: a device
// approved by a device approved by a device, and so on, never runs this deep
// in practice, and a cycle a corrupt volume might hold must not spin.
const tokenLineageHops = 16

// TokenLineageRoot is the token at the top of id's approval chain: the token
// that approved id's sign-in (via_token), that token's approver, and so on,
// up to the first with none, or id itself. A token whose approver is gone
// (revoked, ON DELETE SET NULL) is its own root from then on. An id no row
// holds answers itself.
func (db *DB) TokenLineageRoot(id string) string {
	root := id
	_ = db.read(func(tx *sql.Tx) error {
		for range tokenLineageHops {
			var via sql.NullString
			if err := tx.QueryRow(`SELECT via_token FROM tokens WHERE id = ?`, root).Scan(&via); err != nil || !via.Valid || via.String == "" {
				return nil
			}
			root = via.String
		}
		return nil
	})
	return root
}
