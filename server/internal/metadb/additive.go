package metadb

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
)

// additiveColumns and additiveObjects are the columns and objects a stamp-1
// volume made by an earlier build may lack. schemaSQL already holds every one
// of them, so a fresh volume is created in its final shape in one step; the
// serving open adds whichever an existing volume lacks, so a volume kept
// across a reinstall ends in that same shape
// (TestAnAddedVolumeHasTheFreshShape). Every added column is nullable and
// placed last in its table in schemaSQL, where ADD COLUMN puts it. Only the
// serving open adds them; OpenAsIs never alters a volume another server may
// be serving.
//
// Once a public release exists, a column or object added here must be one
// the previous public release provably ignores (it names its columns in
// every statement and never names a table or index it did not create), so a
// rollback to that release still serves the volume: prevrelease/freeze.sh
// freezes its metadb, and server 1.8.7's, for the tests that prove it.
var additiveColumns = []struct{ table, column, decl string }{
	{"users", "totp_pending", "TEXT"},
	{"shares", "password_sealed", "BLOB"},
	{"shares", "links_off_at", "INTEGER"},
	{"shares", "copying_from", "TEXT"},
	{"scheduled", "password_sealed", "BLOB"},
	{"tokens", "push_relay", "TEXT"},
	{"tokens", "push_handle", "TEXT"},
	{"tokens", "push_key", "BLOB"},
	{"tokens", "push_tag", "TEXT"},
	{"tokens", "push_muted", "TEXT"},
	{"tokens", "active_at", "INTEGER"},
	{"tokens", "via_token", "TEXT REFERENCES tokens(id) ON DELETE SET NULL"},
	{"tokens", "kind", "TEXT"},
	{"tokens", "idle_until", "INTEGER"},
	{"tokens", "expires_at", "INTEGER"},
	{"tokens", "elevated_until", "INTEGER"},
	{"tokens", "keep", "INTEGER"},
	{"tokens", "sign_in_method", "TEXT"},
	{"tokens", "approved_by_label", "TEXT"},
	{"device_links", "stepped_up", "INTEGER"},
	{"files", "fold_key", "TEXT"},
	{"folders", "fold_key", "TEXT"},
	{"files", "zip_crc", "TEXT"},
	{"users", "sign_in_off_at", "INTEGER"},
	{"shares", "grant_gen", "INTEGER"},
	{"login_starts", "device_request", "TEXT"},
	{"login_picks", "left_at", "INTEGER"},
	{"groups", "external_label", "TEXT"},
	{"groups", "synced_at", "INTEGER"},
	{"groups", "sync_error", "TEXT"},
	{"grant_changes", "actor", "TEXT"},
	{"files", "declared_by", "TEXT"},
	{"files", "committed_by", "TEXT"},
	{"login_providers", "settings", "TEXT"},
	{"login_starts", "pending_digest", "TEXT"},
	{"tokens", "limited", "INTEGER"},
	{"login_providers", "directory_state", "TEXT"},
	{"login_providers", "scim_token_hash", "TEXT"},
	{"login_providers", "scim_token_at", "INTEGER"},
	{"login_providers", "scim_last_request_at", "INTEGER"},
	{"scim_users", "conflict_reason", "TEXT"},
	{"scim_users", "email_type", "TEXT"},
	{"login_providers", "scim_match_done", "INTEGER"},
	{"users", "display_name", "TEXT"},
	{"login_providers", "slack_signing_sealed", "BLOB"},
	{"login_providers", "slack_signing_at", "INTEGER"},
	{"user_identities", "slack_event_id", "TEXT"},
	{"user_identities", "slack_check_due", "INTEGER"},
}

// retiredObjects are objects the base schema does not hold and no statement
// reads; a volume an earlier build created may still carry each. Each is one the
// previous public release names in no statement and whose presence it never
// checks, so a rollback serves the volume without it; that release does not
// re-create it either, since it creates its schema only on a new volume
// (TestDropRetiredDropsTheUnreadHashIndex). files_sha is the index of
// committed files' hashes.
var retiredObjects = []struct{ typ, name string }{
	{"index", "files_sha"},
}

// deferredObjects are additive indexes whose build reads a whole table of an
// existing volume. The base schema holds each, so a fresh volume is born
// with it; an existing volume gains it from BuildDeferred, which the server
// runs in the background once its listener is open, so the updater's health
// wait never includes the build. Every statement that an index here serves
// answers the same without it, by a longer read. shares_copying is the index
// of the shares whose duplication is unfinished, which every boot reads.
// files_grantee holds the files a person other than the share's owner
// declared or committed, and the three after it the grants and group members
// by who added them: deleting an account reads each instead of its table.
//
// under, when set, is the database size in bytes from which BuildDeferred
// leaves the index unbuilt: every write waits for a build, and the build of
// an index on files reads every file's row, which on a database of that
// size is a wait of minutes.
var deferredObjects = []struct {
	name, create string
	under        int64
}{
	{name: "shares_copying", create: `CREATE INDEX IF NOT EXISTS shares_copying ON shares(copying_from) WHERE copying_from IS NOT NULL`},
	{name: "files_grantee", create: `CREATE INDEX IF NOT EXISTS files_grantee ON files(declared_by, committed_by) WHERE declared_by IS NOT NULL OR committed_by IS NOT NULL`,
		under: deferredFilesUnder},
	{name: "share_user_grants_by", create: `CREATE INDEX IF NOT EXISTS share_user_grants_by ON share_user_grants(granted_by)`},
	{name: "share_group_grants_by", create: `CREATE INDEX IF NOT EXISTS share_group_grants_by ON share_group_grants(granted_by)`},
	{name: "group_members_by", create: `CREATE INDEX IF NOT EXISTS group_members_by ON group_members(added_by)`},
}

// deferredFilesUnder is the database size under which a deferred index on
// files is built: 4 GiB, which a disk reads in well under a minute.
const deferredFilesUnder = 4 << 30

// additiveObjects run after additiveColumns; each is idempotent.
var additiveObjects = []string{
	`CREATE INDEX IF NOT EXISTS shares_owner_search ON shares(owner, inbox, name_lower, created_at DESC, id DESC, bytes)`,
	`CREATE INDEX IF NOT EXISTS tokens_push ON tokens(username) WHERE push_handle IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS tokens_user ON tokens(username, created_at, id)`,
	`CREATE INDEX IF NOT EXISTS tokens_client ON tokens(client_version, username)`,
	`CREATE INDEX IF NOT EXISTS tokens_via ON tokens(via_token)`,
	`CREATE INDEX IF NOT EXISTS shares_pending ON shares(owner) WHERE files > committed`,
	`CREATE INDEX IF NOT EXISTS files_committed ON files(share_id, committed_at) WHERE pending = 0`,
	`CREATE TABLE IF NOT EXISTS push_state (owner TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  PRIMARY KEY (owner, kind)) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS device_links (
  id              TEXT PRIMARY KEY,
  username        TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  minted_by_token TEXT NOT NULL REFERENCES tokens ON DELETE CASCADE,
  secret_hash     TEXT NOT NULL UNIQUE,
  minted_addr     TEXT NOT NULL,
  state           TEXT NOT NULL,
  expires_at      INTEGER NOT NULL,
  window_ends_at  INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  claim_id        TEXT UNIQUE,
  claim_poll_hash TEXT,
  claim_label     TEXT,
  claim_platform  TEXT,
  claim_number    INTEGER,
  claim_same_addr INTEGER,
  claimed_at      INTEGER,
  stepped_up      INTEGER
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS device_links_user ON device_links(username)`,
	`CREATE INDEX IF NOT EXISTS files_fold ON files(share_id, fold_key)`,
	`CREATE INDEX IF NOT EXISTS folders_fold ON folders(share_id, fold_key)`,
	`CREATE TABLE IF NOT EXISTS sign_in_events (
  id                INTEGER PRIMARY KEY,
  username          TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  at                INTEGER NOT NULL,
  token_id          TEXT,
  label             TEXT NOT NULL,
  approver_token_id TEXT,
  approver_label    TEXT NOT NULL,
  addr_mark         TEXT NOT NULL
) STRICT`,
	`CREATE INDEX IF NOT EXISTS sign_in_events_approver ON sign_in_events(approver_token_id, at)`,
	`CREATE INDEX IF NOT EXISTS sign_in_events_user ON sign_in_events(username, at)`,
	`CREATE TABLE IF NOT EXISTS file_links (
  file_key   TEXT PRIMARY KEY,
  share_id   TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  slug       TEXT NOT NULL,
  created_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID`,
	`CREATE UNIQUE INDEX IF NOT EXISTS file_links_file ON file_links(share_id, slug)`,
	`CREATE TABLE IF NOT EXISTS activity_spans (
  token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
  start_at INTEGER NOT NULL,
  end_at   INTEGER NOT NULL
) STRICT`,
	`CREATE INDEX IF NOT EXISTS activity_spans_token_end ON activity_spans(token_id, end_at)`,
	`CREATE TABLE IF NOT EXISTS login_providers (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, issuer TEXT NOT NULL,
  client_id TEXT, client_secret_sealed BLOB, roster_token_sealed BLOB, enterprise_id TEXT,
  auto_create INTEGER NOT NULL DEFAULT 0, default_quota_bytes INTEGER NOT NULL,
  default_groups TEXT, enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
  verified_at INTEGER, pending_credentials_sealed BLOB, redirect_url TEXT, needs_redirect TEXT, match_done INTEGER,
  setup_link_hash TEXT UNIQUE, setup_link_expires_at INTEGER, unknown_since INTEGER, settings TEXT,
  directory_state TEXT, scim_token_hash TEXT, scim_token_at INTEGER, scim_last_request_at INTEGER, scim_match_done INTEGER,
  slack_signing_sealed BLOB, slack_signing_at INTEGER
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS login_provider_tenants (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  tenant TEXT NOT NULL, label TEXT NOT NULL, PRIMARY KEY (provider_id, tenant)
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS user_identities (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  email TEXT, display_name TEXT, bound_at INTEGER NOT NULL,
  last_check_at INTEGER, last_check TEXT, slack_event_id TEXT, slack_check_due INTEGER,
  PRIMARY KEY (provider_id, subject), UNIQUE (provider_id, username)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS user_identities_user ON user_identities(username)`,
	`CREATE INDEX IF NOT EXISTS user_identities_name ON user_identities(username, display_name)`,
	`CREATE INDEX IF NOT EXISTS user_identities_due ON user_identities(provider_id, last_check_at)`,
	`CREATE INDEX IF NOT EXISTS user_identities_slack_due ON user_identities(slack_check_due) WHERE slack_check_due IS NOT NULL`,
	`CREATE TABLE IF NOT EXISTS login_picks (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  subject TEXT NOT NULL, display_name TEXT, email TEXT, quota_bytes INTEGER NOT NULL,
  picked_by TEXT NOT NULL, picked_at INTEGER NOT NULL, messaged_at INTEGER,
  left_at INTEGER,
  PRIMARY KEY (provider_id, subject)
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS login_syncs (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  started_at INTEGER NOT NULL, finished_at INTEGER, complete INTEGER NOT NULL DEFAULT 0,
  members INTEGER NOT NULL DEFAULT 0, signed_out INTEGER NOT NULL DEFAULT 0,
  picks_left INTEGER NOT NULL DEFAULT 0, error TEXT,
  PRIMARY KEY (provider_id, started_at)
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS login_starts (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL, pkce_verifier_sealed BLOB,
  purpose TEXT NOT NULL, username TEXT REFERENCES users ON DELETE CASCADE,
  keep INTEGER NOT NULL, verified_subject TEXT, verified_email TEXT, verified_name TEXT,
  next_step TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  device_request TEXT, pending_digest TEXT
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, name_fold TEXT NOT NULL UNIQUE,
  builtin TEXT, enabled INTEGER NOT NULL DEFAULT 1,
  provider_id TEXT REFERENCES login_providers ON DELETE SET NULL, external_id TEXT,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  external_label TEXT, synced_at INTEGER, sync_error TEXT,
  CHECK (builtin IS NULL OR builtin = 'everyone'), CHECK (builtin IS NOT NULL OR enabled = 1)
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  added_at INTEGER NOT NULL, added_by TEXT NOT NULL, PRIMARY KEY (group_id, username)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS group_members_user ON group_members(username, group_id)`,
	`CREATE TABLE IF NOT EXISTS share_user_grants (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  can_add INTEGER NOT NULL, can_edit INTEGER NOT NULL, can_share INTEGER NOT NULL,
  granted_by TEXT NOT NULL, granted_at INTEGER NOT NULL,
  PRIMARY KEY (share_id, username)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS share_user_grants_user ON share_user_grants(username, granted_at)`,
	`CREATE TABLE IF NOT EXISTS share_group_grants (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
  can_add INTEGER NOT NULL, can_edit INTEGER NOT NULL, can_share INTEGER NOT NULL,
  granted_by TEXT NOT NULL, granted_at INTEGER NOT NULL,
  PRIMARY KEY (share_id, group_id)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS share_group_grants_group ON share_group_grants(group_id, granted_at)`,
	`CREATE TABLE IF NOT EXISTS share_events (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE, seq INTEGER NOT NULL,
  at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
  PRIMARY KEY (share_id, seq)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS share_events_at ON share_events(at)`,
	`CREATE TABLE IF NOT EXISTS grant_changes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, grantee TEXT NOT NULL, share_id TEXT NOT NULL,
  kind TEXT NOT NULL, at INTEGER NOT NULL,
  notify INTEGER NOT NULL DEFAULT 0, actor TEXT
) STRICT`,
	`CREATE INDEX IF NOT EXISTS grant_changes_grantee ON grant_changes(grantee, seq)`,
	`CREATE INDEX IF NOT EXISTS grant_changes_share ON grant_changes(share_id, seq)`,
	`CREATE TABLE IF NOT EXISTS share_notices (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  kind TEXT NOT NULL, actor TEXT NOT NULL, slack INTEGER NOT NULL DEFAULT 0, at INTEGER NOT NULL,
  PRIMARY KEY (share_id, username, kind)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS share_notices_at ON share_notices(at, share_id, username, kind)`,
	`CREATE TABLE IF NOT EXISTS scim_users (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  id TEXT NOT NULL, external_id TEXT, user_name TEXT NOT NULL, user_name_fold TEXT NOT NULL,
  display_name TEXT, given_name TEXT, family_name TEXT, formatted TEXT, email TEXT,
  active INTEGER NOT NULL, subject TEXT, state TEXT, inactive_since INTEGER,
  created_at INTEGER NOT NULL, modified_at INTEGER NOT NULL, conflict_reason TEXT, email_type TEXT,
  PRIMARY KEY (provider_id, id), UNIQUE (provider_id, user_name_fold)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS scim_users_external ON scim_users(provider_id, external_id)`,
	`CREATE INDEX IF NOT EXISTS scim_users_subject ON scim_users(provider_id, subject)`,
	`CREATE TABLE IF NOT EXISTS scim_groups (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  id TEXT NOT NULL, external_id TEXT, display_name TEXT NOT NULL, display_fold TEXT NOT NULL,
  group_id TEXT REFERENCES groups ON DELETE SET NULL,
  created_at INTEGER NOT NULL, modified_at INTEGER NOT NULL,
  PRIMARY KEY (provider_id, id), UNIQUE (provider_id, display_fold)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS scim_groups_group ON scim_groups(group_id)`,
	`CREATE TABLE IF NOT EXISTS scim_group_members (
  provider_id TEXT NOT NULL, scim_group_id TEXT NOT NULL, scim_user_id TEXT NOT NULL,
  PRIMARY KEY (provider_id, scim_group_id, scim_user_id),
  FOREIGN KEY (provider_id, scim_group_id) REFERENCES scim_groups ON DELETE CASCADE
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS scim_group_members_user ON scim_group_members(provider_id, scim_user_id)`,
	`CREATE INDEX IF NOT EXISTS users_admins ON users(role) WHERE role = 'admin'`,
	`CREATE INDEX IF NOT EXISTS users_invite ON users(invite_hash) WHERE invite_hash IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS device_links_minter ON device_links(minted_by_token)`,
	`CREATE INDEX IF NOT EXISTS login_starts_user ON login_starts(username)`,
	`CREATE INDEX IF NOT EXISTS login_starts_provider ON login_starts(provider_id)`,
	`CREATE INDEX IF NOT EXISTS groups_provider ON groups(provider_id)`,
	`CREATE INDEX IF NOT EXISTS share_notices_user ON share_notices(username)`,
	`CREATE TABLE IF NOT EXISTS play_places (
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  share_id TEXT NOT NULL, slug TEXT NOT NULL,
  size INTEGER NOT NULL, committed_ms INTEGER NOT NULL, at_ms INTEGER NOT NULL, saved_at INTEGER NOT NULL,
  PRIMARY KEY (username, share_id, slug)
) STRICT, WITHOUT ROWID`,
	`CREATE INDEX IF NOT EXISTS play_places_share ON play_places(share_id)`,
	`CREATE INDEX IF NOT EXISTS play_places_saved ON play_places(saved_at)`,
	`CREATE INDEX IF NOT EXISTS play_places_user ON play_places(username, saved_at)`,
	`CREATE TABLE IF NOT EXISTS play_places_gone (share_id TEXT PRIMARY KEY) STRICT, WITHOUT ROWID`,
}

// ensureAdditive adds every additive column and object the volume lacks,
// inside the caller's transaction, so a crash leaves all of them or none;
// one already there is left alone, which makes it safe on every boot. A
// column of a table the volume lacks is skipped: that table is itself an
// additive object, created afterwards with the column already in it. Last,
// it puts every account in an enabled Everyone (ensureEveryone), since a
// release that never heard of Everyone may have created accounts.
func ensureAdditive(tx *sql.Tx) error {
	for _, c := range additiveColumns {
		var tables, n int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`,
			c.table).Scan(&tables); err != nil {
			return err
		}
		if tables == 0 {
			continue
		}
		if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`,
			c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.decl); err != nil {
				return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
			}
		}
	}
	for _, q := range additiveObjects {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("add object: %w", err)
		}
	}
	return ensureEveryone(tx, time.Now())
}

// BuildDeferred builds each deferred index the volume lacks, each in a write
// of its own, and answers how many it built and the names of the ones it
// left unbuilt because the database is at or past their size (under); a
// volume holding them all costs one read. Every write waits while one index
// is built and runs between two. Never run on an OpenAsIs volume.
func (db *DB) BuildDeferred() (built int, left []string, err error) {
	held := func(tx *sql.Tx, name string) (bool, error) {
		var n int
		err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&n)
		return n > 0, err
	}
	var missing []string
	var size int64
	if err := db.read(func(tx *sql.Tx) error {
		for _, o := range deferredObjects {
			has, err := held(tx, o.name)
			if err != nil {
				return err
			}
			if !has {
				missing = append(missing, o.name)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		var pages, pageSize int64
		if err := tx.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
			return err
		}
		if err := tx.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
			return err
		}
		size = pages * pageSize
		return nil
	}); err != nil {
		return 0, nil, err
	}
	for _, o := range deferredObjects {
		if !slices.Contains(missing, o.name) {
			continue
		}
		if o.under > 0 && size >= o.under {
			left = append(left, o.name)
			continue
		}
		err := db.write(func(tx *sql.Tx) error {
			has, err := held(tx, o.name)
			if err != nil || has {
				return err
			}
			if _, err := tx.Exec(o.create); err != nil {
				return fmt.Errorf("build deferred index %s: %w", o.name, err)
			}
			built++
			return nil
		})
		if err != nil {
			return built, left, err
		}
	}
	return built, left, nil
}

// DropRetired drops each retired object the volume still holds, in one
// write, and answers how many it dropped; a volume holding none costs one
// read. The server runs it in the background once its listener is open,
// never on an OpenAsIs volume: at 1,000,000 shares files_sha is about two
// million pages, a minute and more of I/O that must not delay the updater's
// health wait, and every write waits for it meanwhile.
func (db *DB) DropRetired() (int, error) {
	present := func(tx *sql.Tx) ([]string, error) {
		var names []string
		for _, o := range retiredObjects {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = ? AND name = ?`,
				o.typ, o.name).Scan(&n); err != nil {
				return nil, err
			}
			if n > 0 {
				names = append(names, "DROP "+strings.ToUpper(o.typ)+" "+o.name)
			}
		}
		return names, nil
	}
	var drops []string
	if err := db.read(func(tx *sql.Tx) (err error) {
		drops, err = present(tx)
		return err
	}); err != nil || len(drops) == 0 {
		return 0, err
	}
	dropped := 0
	err := db.write(func(tx *sql.Tx) error {
		drops, err := present(tx)
		if err != nil {
			return err
		}
		for _, q := range drops {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		dropped = len(drops)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return dropped, nil
}
