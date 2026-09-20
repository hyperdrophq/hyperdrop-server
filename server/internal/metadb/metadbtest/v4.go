// Package metadbtest writes data volumes at stamps a test needs and the
// server no longer creates: the schema ladder is tested against what a
// volume holds, not against what the current schema text says it should.
// It imports nothing from metadb, so metadb's own tests can use it.
package metadbtest

import (
	"database/sql"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// SchemaV4 is the stamp-4 schema, as a 3.0.x volume holds it.
const SchemaV4 = `
CREATE TABLE users (
  username           TEXT PRIMARY KEY,
  password_hash      TEXT NOT NULL,
  role               TEXT NOT NULL,              -- 'admin' | 'user'
  created_at         INTEGER NOT NULL,
  disabled           INTEGER NOT NULL DEFAULT 0,
  account_expires_at INTEGER,
  quota_bytes        INTEGER NOT NULL DEFAULT 0, -- 0 = unlimited
  max_drop_bytes     INTEGER NOT NULL DEFAULT 0,
  max_drop_ttl_s     INTEGER NOT NULL DEFAULT 0,
  no_embed           INTEGER NOT NULL DEFAULT 0,
  totp_secret        TEXT,                       -- NULL = 2FA off
  totp_confirmed_at  INTEGER,                    -- NULL = enrolment unfinished, reads as off
  totp_last_step     INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE user_source_roots (                 -- admin-set linked-drop allowlist
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  root     TEXT NOT NULL,
  PRIMARY KEY (username, root)
) STRICT, WITHOUT ROWID;

CREATE TABLE tokens (                            -- device tokens; the raw token is never stored
  id           TEXT PRIMARY KEY,
  username     TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  sha256       TEXT NOT NULL UNIQUE,             -- bearer lookup
  label        TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE recovery_codes (                    -- SHA-256 of each unused code
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  sha256   TEXT NOT NULL,
  PRIMARY KEY (username, sha256)
) STRICT, WITHOUT ROWID;

CREATE TABLE drops (
  id            TEXT PRIMARY KEY,                -- 10-char base58, ValidID-checked before any query
  owner         TEXT NOT NULL REFERENCES users,  -- RESTRICT: the API deletes drops before an account
  name          TEXT NOT NULL,
  name_lower    TEXT NOT NULL,                   -- ?q= search key
  folder        INTEGER NOT NULL DEFAULT 0,
  entry         TEXT NOT NULL DEFAULT '',        -- opens: page
  media         INTEGER NOT NULL DEFAULT 0,      -- opens: gallery
  listing       INTEGER NOT NULL DEFAULT 0,      -- opens: listing
  catch         INTEGER NOT NULL DEFAULT 0,
  note          TEXT NOT NULL DEFAULT '',        -- catch only
  closed        INTEGER NOT NULL DEFAULT 0,
  max_bytes     INTEGER NOT NULL DEFAULT 0,
  max_files     INTEGER NOT NULL DEFAULT 0,
  notify_off    INTEGER NOT NULL DEFAULT 0,
  seen_at       INTEGER,
  password_hash TEXT,                            -- NULL = no password
  password_gen  INTEGER NOT NULL DEFAULT 0,      -- bumps revoke access cookies
  created_at    INTEGER NOT NULL,
  modified_at   INTEGER,
  expires_at    INTEGER,
  bytes         INTEGER NOT NULL DEFAULT 0,      -- committed bytes, kept by the files triggers
  committed     INTEGER NOT NULL DEFAULT 0,      -- committed file count
  files         INTEGER NOT NULL DEFAULT 0,      -- including pending
  CHECK ((entry <> '') + media + listing <= 1)   -- one View answer, enforced by the database
) STRICT, WITHOUT ROWID;

-- catch sits beside owner because every listing filters on it: without it an
-- offset skip reads a table row per skipped index entry to test the kind.
CREATE INDEX drops_owner_created ON drops(owner, catch, created_at DESC, id DESC);
CREATE INDEX drops_owner_name    ON drops(owner, catch, name_lower, created_at DESC, id DESC);
CREATE INDEX drops_expiring      ON drops(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX drops_created       ON drops(catch, created_at DESC, id DESC);
-- the empty-drop sweep runs every tick and matches almost nothing; the
-- partial index holds only the drops that are still waiting for a byte.
CREATE INDEX drops_empty         ON drops(created_at) WHERE committed = 0 AND catch = 0;

CREATE TABLE owner_stats (                       -- kept by triggers; usage and page totals in O(1)
  owner     TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,
  drops     INTEGER NOT NULL,
  bytes     INTEGER NOT NULL,
  committed INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE files (
  drop_id        TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  path           TEXT NOT NULL,                  -- NFC relpath, the on-disk name under files/
  slug           TEXT NOT NULL,                  -- UUIDv4, the public token
  size           INTEGER NOT NULL,
  sha256         TEXT,                           -- NULL while pending
  mime           TEXT NOT NULL DEFAULT '',
  pending        INTEGER NOT NULL DEFAULT 0,
  committed_at   INTEGER,
  added_at       INTEGER,
  upload_session TEXT NOT NULL DEFAULT '',       -- the catch's per-sender grouping
  declared_at    INTEGER,                        -- when the pending row was declared
  PRIMARY KEY (drop_id, path)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX files_slug ON files(drop_id, slug);
CREATE INDEX files_sha ON files(sha256) WHERE sha256 IS NOT NULL;  -- backup and migration
CREATE INDEX files_pending ON files(declared_at) WHERE pending = 1;

CREATE TABLE folders (                           -- explicit empty-folder records
  drop_id TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  path    TEXT NOT NULL,
  PRIMARY KEY (drop_id, path)
) STRICT, WITHOUT ROWID;

CREATE TABLE scheduled (                         -- one scheduled change per field
  drop_id       TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  kind          TEXT NOT NULL,                   -- 'password' | 'expiry'
  apply_at      INTEGER NOT NULL,
  clear         INTEGER NOT NULL DEFAULT 0,
  password_hash TEXT,
  expires_at    INTEGER,
  PRIMARY KEY (drop_id, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX scheduled_due ON scheduled(apply_at);

CREATE TABLE drop_sources (
  drop_id  TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  source   TEXT NOT NULL,                        -- root-relative server path
  position INTEGER NOT NULL,                     -- order as added
  fixed    INTEGER NOT NULL DEFAULT 0,           -- 1 = shows only the 'fixed' source_paths rows
  PRIMARY KEY (drop_id, source)
) STRICT, WITHOUT ROWID;

CREATE TABLE source_paths (                      -- the fixed list and the hidden list, source-relative
  drop_id TEXT NOT NULL,
  source  TEXT NOT NULL,
  kind    TEXT NOT NULL,                         -- 'fixed' | 'hidden'
  rel     TEXT NOT NULL,
  PRIMARY KEY (drop_id, source, kind, rel),
  FOREIGN KEY (drop_id, source) REFERENCES drop_sources ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE linked_slugs (                      -- a linked entry's slug survives hide and show
  drop_id TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  rel     TEXT NOT NULL,                         -- as listed (prefixed when several sources)
  slug    TEXT NOT NULL,
  PRIMARY KEY (drop_id, rel)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX linked_slugs_slug ON linked_slugs(drop_id, slug);

CREATE TABLE gallery (
  drop_id     TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  slug        TEXT NOT NULL,
  width       INTEGER,
  height      INTEGER,
  duration_ms INTEGER,
  taken_at    INTEGER,
  PRIMARY KEY (drop_id, slug)
) STRICT, WITHOUT ROWID;

CREATE TABLE changes (
  seq     INTEGER PRIMARY KEY AUTOINCREMENT,     -- the client cursor; never reused
  owner   TEXT NOT NULL,
  drop_id TEXT NOT NULL,                         -- no FK: a deletion outlives its drop
  deleted INTEGER NOT NULL,
  at      INTEGER NOT NULL
) STRICT;
CREATE INDEX changes_owner ON changes(owner, seq);
CREATE INDEX changes_drop ON changes(drop_id, seq);

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;

CREATE TRIGGER files_ai AFTER INSERT ON files BEGIN
  UPDATE drops SET files = files + 1,
    committed = committed + (new.pending = 0),
    bytes = bytes + CASE WHEN new.pending = 0 THEN new.size ELSE 0 END
  WHERE id = new.drop_id;
END;
CREATE TRIGGER files_ad AFTER DELETE ON files BEGIN
  UPDATE drops SET files = files - 1,
    committed = committed - (old.pending = 0),
    bytes = bytes - CASE WHEN old.pending = 0 THEN old.size ELSE 0 END
  WHERE id = old.drop_id;
END;
CREATE TRIGGER files_au AFTER UPDATE OF size, pending ON files BEGIN
  UPDATE drops SET
    committed = committed - (old.pending = 0) + (new.pending = 0),
    bytes = bytes - CASE WHEN old.pending = 0 THEN old.size ELSE 0 END
                  + CASE WHEN new.pending = 0 THEN new.size ELSE 0 END
  WHERE id = new.drop_id;
END;
CREATE TRIGGER drops_ai AFTER INSERT ON drops BEGIN
  INSERT INTO owner_stats(owner, drops, bytes, committed) VALUES (new.owner, 1, new.bytes, new.committed)
  ON CONFLICT(owner) DO UPDATE SET drops = drops + 1, bytes = bytes + excluded.bytes, committed = committed + excluded.committed;
END;
CREATE TRIGGER drops_ad AFTER DELETE ON drops BEGIN
  UPDATE owner_stats SET drops = drops - 1, bytes = bytes - old.bytes, committed = committed - old.committed WHERE owner = old.owner;
END;
CREATE TRIGGER drops_au AFTER UPDATE OF bytes, committed ON drops BEGIN
  UPDATE owner_stats SET bytes = bytes - old.bytes + new.bytes, committed = committed - old.committed + new.committed WHERE owner = new.owner;
END;
`

// WriteStamp4Volume creates <dir>/hyperdrop.db holding SchemaV4 stamped 4,
// with the pragmas the server opens it under. It seeds no rows.
func WriteStamp4Volume(dir string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "hyperdrop.db")+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(SchemaV4); err != nil {
		return err
	}
	_, err = db.Exec(`PRAGMA user_version = 4`)
	return err
}
