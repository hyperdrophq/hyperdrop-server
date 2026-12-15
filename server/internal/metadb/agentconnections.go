package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// An agent connection is an AI app's sign-in over the remote MCP endpoint
// (api/mcp*.go): a row in tokens with kind 'agent', so it is listed among
// the account's signed-in devices, revocable there, and revoked by a
// password change like any device. It is never a bearer token of the /api
// surface, on this server or on a release that knows nothing of it: its
// value has its own prefix and its row stores AgentTokenHash, a
// domain-separated hash, so the bearer lookup (TokenHash, the plain
// SHA-256) never matches it. Only the MCP endpoint computes the agent hash.
//
// A connection is minted when its owner allows it on the sign-in page and
// is pending until the AI app collects it: idle_until holds the instant an
// uncollected one ends, and ConfirmAgentConnection clears it. Its end
// (expires_at) follows the device token's rules (sessionlimit.go): none for a
// password sign-in, no later than its approver's for one a device allowed,
// and one counted from a bind or a directory's change like every sign-in of
// the account.

// agentOrphaned reports whether an agent connection signed in by method is
// one a device allowed whose device is gone (hasVia false). This tree takes
// such a connection with its device (RevokeTokenCascade, and an end no later
// than the device's); a release that knows nothing of agent connections
// deletes the device alone, which leaves the connection's via_token NULL, so
// the connection is ended by that alone.
func agentOrphaned(method string, hasVia bool) bool {
	return method == SignInMethodApproved && !hasVia
}

// AgentSwitchSetting is the server setting that holds "off" while the
// administrator has AI apps turned off; absent, they are on.
const AgentSwitchSetting = "agents.enabled"

// agentsOffTx reports whether AI apps are turned off, read inside tx.
func agentsOffTx(tx *sql.Tx) (bool, error) {
	v, ok, err := settingTx(tx, AgentSwitchSetting)
	return ok && v == "off", err
}

// AgentTokenPrefix starts every agent connection's raw value.
const AgentTokenPrefix = "hd_a_"

// TokenKindAgent is an agent connection's kind.
const TokenKindAgent = "agent"

// AgentTokenHash is what the database keeps of an agent connection's value.
func AgentTokenHash(raw string) string {
	sum := sha256.Sum256([]byte("hyperdrop-agent-connection\n" + raw))
	return hex.EncodeToString(sum[:])
}

// mintAgentConnectionTx stores a pending agent connection for name that
// ends at collectBy unless confirmed, and at end (nil for none) whatever
// happens, and answers its raw value, the only moment it exists. Runs inside
// tx; the account's trim (trimTokens) counts it like any device. It mints
// nothing while AI apps are turned off (ErrAgentsOff), read in tx, so a mint
// and TurnAgentsOff are ordered by the database: a mint after the switch went
// off is refused, and one before it is deleted with every other connection.
func mintAgentConnectionTx(tx *sql.Tx, name, label, method string, end *time.Time, now, collectBy time.Time) (raw, id string, err error) {
	if off, err := agentsOffTx(tx); err != nil {
		return "", "", err
	} else if off {
		return "", "", ErrAgentsOff
	}
	if err := refuseSignInOff(tx, name); err != nil {
		return "", "", err
	}
	var expires any
	if end != nil {
		expires = toNS(*end)
	}
	raw, id = AgentTokenPrefix+randomHex(32), randomHex(8)
	if _, err := tx.Exec(`INSERT INTO tokens(id, username, sha256, label, created_at, kind, idle_until, expires_at, sign_in_method)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, name, AgentTokenHash(raw), clampLabel(label), toNS(secs(now)), TokenKindAgent, toNS(collectBy), expires, method); err != nil {
		return "", "", err
	}
	return raw, id, trimTokens(tx, name, now, []string{id})
}

// MintAgentConnectionIfPasswordIs is MintTokenIfPasswordIs for an agent
// connection: the password hash and the second factor are checked in the
// transaction that mints it, and the connection is marked
// SignInMethodPassword.
func (db *DB) MintAgentConnectionIfPasswordIs(name, label, passwordHash, code string, now, collectBy time.Time) (string, error) {
	return db.mintIfPasswordIs(name, passwordHash, code, now, func(tx *sql.Tx) (string, error) {
		raw, _, err := mintAgentConnectionTx(tx, name, label, SignInMethodPassword, nil, now, collectBy)
		return raw, err
	})
}

// MintAgentConnectionApprovedBy mints the agent connection a signed-in
// device allowed for account name, answering the account, the connection's
// raw value and id, and the approving device's label. The approving device
// token approverID must still be one of the account's device tokens, not
// ended at now and not one a phone signed in (ErrNoSuchToken otherwise),
// the account active (ErrInactive) and, when the pushed directory of the
// login it is bound to is active, assigned there (accountAssignedTx:
// ErrNotAssigned), all read in the transaction that mints, which records the
// approver as the connection's via_token: a revoke of that device takes the
// connection with it (RevokeTokenCascade). A connection allowed by a device
// token with an end ends no later (approverEnd).
func (db *DB) MintAgentConnectionApprovedBy(name, approverID, label string, now, collectBy time.Time) (u User, raw, id, approver string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT label FROM tokens WHERE id = ? AND username = ? AND kind IS NULL
			AND sign_in_method IS NOT ?`, approverID, name, SignInMethodPhone).Scan(&approver); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNoSuchToken
			}
			return err
		}
		end, ended, err := approverEnd(tx, approverID, now)
		if err != nil {
			return err
		}
		if ended {
			return ErrNoSuchToken
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if err := accountAssignedTx(tx, u); err != nil {
			return err
		}
		if raw, id, err = mintAgentConnectionTx(tx, name, label, SignInMethodApproved, end, now, collectBy); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE tokens SET via_token = ?, approved_by_label = ? WHERE id = ?`, approverID, approver, id)
		return err
	})
	return
}

// ConfirmAgentConnection makes the pending connection whose value is raw a
// lasting one, at now: ErrBadCredentials when raw names none, or one whose
// time to be collected or whose end ran out, which PruneAgentConnections
// removes, and ErrAgentsOff while AI apps are turned off.
func (db *DB) ConfirmAgentConnection(raw string, now time.Time) error {
	if !strings.HasPrefix(raw, AgentTokenPrefix) {
		return ErrBadCredentials
	}
	h := AgentTokenHash(raw)
	return db.write(func(tx *sql.Tx) error {
		if off, err := agentsOffTx(tx); err != nil {
			return err
		} else if off {
			return ErrAgentsOff
		}
		res, err := tx.Exec(`UPDATE tokens SET idle_until = NULL WHERE sha256 = ?1 AND kind = ?2 AND idle_until > ?3
			AND (expires_at IS NULL OR expires_at > ?3)`, h, TokenKindAgent, toNS(now))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrBadCredentials
		}
		return nil
	})
}

// EndAgentConnection deletes the agent connection whose value is raw; a
// value that names none ends nothing.
func (db *DB) EndAgentConnection(raw string) error {
	if !strings.HasPrefix(raw, AgentTokenPrefix) {
		return nil
	}
	_, err := db.execCount(`DELETE FROM tokens WHERE sha256 = ? AND kind = ?`, AgentTokenHash(raw), TokenKindAgent)
	return err
}

// UserByAgentToken resolves an agent connection's raw value at now to its
// account and its own row. A pending connection, one past its end and one
// whose allowing device is gone (agentOrphaned) answer ErrBadCredentials, like an unknown one: only a collected connection
// calls anything. The last-used stamp is kept as UserByToken keeps it.
func (db *DB) UserByAgentToken(raw string, now time.Time) (User, Token, error) {
	if !strings.HasPrefix(raw, AgentTokenPrefix) {
		return User{}, Token{}, ErrBadCredentials
	}
	h := AgentTokenHash(raw)
	var u User
	var lastUsed, pending, expires sql.NullInt64
	var method, via sql.NullString
	err := db.read(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT username, last_used_at, idle_until, expires_at, sign_in_method, via_token FROM tokens
			WHERE sha256 = ? AND kind = ?`, h, TokenKindAgent).Scan(&name, &lastUsed, &pending, &expires, &method, &via); err != nil {
			return err
		}
		var err error
		u, err = scanUser(tx, name)
		return err
	})
	ended := (expires.Valid && !now.Before(fromNS(expires.Int64))) || agentOrphaned(method.String, via.Valid)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrUserNotFound) || (err == nil && (pending.Valid || ended)) {
		return User{}, Token{}, ErrBadCredentials
	}
	if err != nil {
		return User{}, Token{}, err
	}
	if !u.Active(now) {
		return User{}, Token{}, ErrInactive
	}
	use := useAt(now, lastUsed, "", ClientInfo{})
	if use.due() {
		_ = db.write(func(tx *sql.Tx) error { return use.record(tx, h) })
	}
	return u, patchToken(&u, h, use.apply), nil
}

// RevokeAgentConnections deletes every account's agent connections and
// answers how many, leaving every device token and web session.
func (db *DB) RevokeAgentConnections() (int, error) {
	return db.execCount(`DELETE FROM tokens WHERE kind = ?`, TokenKindAgent)
}

// TurnAgentsOff stores the AI apps switch off and deletes every account's
// agent connections in one transaction, answering how many it deleted.
func (db *DB) TurnAgentsOff() (n int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := setMeta(tx, settingPrefix+AgentSwitchSetting, "off"); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM tokens WHERE kind = ?`, TokenKindAgent)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		n = int(c)
		return nil
	})
	return n, err
}

// PruneAgentConnections deletes the agent connections that have ended at
// now, the pending ones nobody collected, those past their end and those
// whose allowing device is gone (agentOrphaned), and answers how many.
func (db *DB) PruneAgentConnections(now time.Time) (int, error) {
	return db.execCount(`DELETE FROM tokens WHERE kind = ?1 AND (idle_until <= ?2 OR expires_at <= ?2
		OR (sign_in_method = ?3 AND via_token IS NULL))`, TokenKindAgent, toNS(now), SignInMethodApproved)
}
