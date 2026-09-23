package metadb

// schemaSQL is the whole schema for a fresh database: every table, its
// indexes, and the triggers that keep owner_stats and the drops row totals
// in O(1). Applied once, inside the same transaction that stamps PRAGMA
// user_version. A volume at an older stamp is carried forward by
// schemaSteps instead.
const schemaSQL = `
CREATE TABLE users (
  username           TEXT PRIMARY KEY,
  password_hash      TEXT NOT NULL,
  role               TEXT NOT NULL,              -- 'admin' | 'user'
  created_at         INTEGER NOT NULL,
  disabled           INTEGER NOT NULL DEFAULT 0,
  account_expires_at INTEGER,
  quota_bytes        INTEGER NOT NULL DEFAULT 0, -- 0 = unlimited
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
  id              TEXT PRIMARY KEY,
  username        TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  sha256          TEXT NOT NULL UNIQUE,          -- bearer lookup
  label           TEXT NOT NULL DEFAULT '',
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER,
  client_version  TEXT NOT NULL DEFAULT '',      -- the newest client this token was last used from
  client_platform TEXT NOT NULL DEFAULT ''       -- macos | windows | linux | ios | android | cli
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
  text          INTEGER NOT NULL DEFAULT 0,      -- a text drop: one text file, opened as that file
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
  visitors      INTEGER NOT NULL DEFAULT 0,      -- distinct visitor tokens, kept by the visitors triggers
  CHECK ((entry <> '') + media + listing <= 1),  -- one View answer, enforced by the database
  CHECK (text + catch <= 1),                     -- a text drop is never a catch
  CHECK (text = 0 OR (entry = '' AND media = 0 AND listing = 0))  -- a text drop opens as its file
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
  drop_id       TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  source        TEXT NOT NULL,                   -- root-relative server path
  position      INTEGER NOT NULL,                -- order as added
  fixed         INTEGER NOT NULL DEFAULT 0,      -- 1 = shows only the 'fixed' source_paths rows
  revoked_at    INTEGER,                         -- set while the owner's allowlist no longer covers the source
  revoked_files INTEGER,                         -- entries the source listed when it was revoked; NULL = unreadable then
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

CREATE TABLE visitors (                          -- one row per distinct visitor token, per drop
  drop_id TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  token   BLOB NOT NULL,                         -- HMAC of the visitor cookie or of address plus User-Agent
  PRIMARY KEY (drop_id, token)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER visitors_ai AFTER INSERT ON visitors BEGIN
  UPDATE drops SET visitors = visitors + 1 WHERE id = new.drop_id;
END;
CREATE TRIGGER visitors_ad AFTER DELETE ON visitors BEGIN
  UPDATE drops SET visitors = visitors - 1 WHERE id = old.drop_id;
END;
`

// schemaSteps holds, for each stamp it knows, the SQL that carries a
// database from that stamp to the next one. ensureSchema runs the steps from
// the volume's stamp up to SchemaVersion inside the one transaction that
// restamps it, so a crash mid-upgrade leaves the old stamp and the old
// schema. SQLite cannot add a CHECK constraint to an existing table, so the
// two text CHECKs above exist on fresh volumes only; the rules they state are
// enforced in Go (validateCreate, applyUpdate) for every volume.
var schemaSteps = map[int]string{
	4: schemaStep4to5,
	5: schemaStep5to6,
}

// schemaStep4to5 adds the visitors table and its counter, and the text kind.
const schemaStep4to5 = `
CREATE TABLE visitors (
  drop_id TEXT NOT NULL REFERENCES drops ON DELETE CASCADE,
  token   BLOB NOT NULL,
  PRIMARY KEY (drop_id, token)
) STRICT, WITHOUT ROWID;
ALTER TABLE drops ADD COLUMN visitors INTEGER NOT NULL DEFAULT 0;
ALTER TABLE drops ADD COLUMN text INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER visitors_ai AFTER INSERT ON visitors BEGIN
  UPDATE drops SET visitors = visitors + 1 WHERE id = new.drop_id;
END;
CREATE TRIGGER visitors_ad AFTER DELETE ON visitors BEGIN
  UPDATE drops SET visitors = visitors - 1 WHERE id = old.drop_id;
END;
`

// schemaStep5to6 adds the revoke columns to drop_sources, the client
// columns to tokens, and drops the per-drop size and lifetime columns: an
// account's one storage limit is its quota.
const schemaStep5to6 = `
ALTER TABLE drop_sources ADD COLUMN revoked_at INTEGER;
ALTER TABLE drop_sources ADD COLUMN revoked_files INTEGER;
ALTER TABLE tokens ADD COLUMN client_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN client_platform TEXT NOT NULL DEFAULT '';
ALTER TABLE users DROP COLUMN max_drop_bytes;
ALTER TABLE users DROP COLUMN max_drop_ttl_s;
`
