package metadb

// schemaSQL is the whole schema: every table, its indexes, and the triggers
// that keep owner_stats and the shares row totals in O(1). Applied once to an
// empty database, inside the same transaction that stamps PRAGMA
// user_version = SchemaVersion.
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
  totp_last_step     INTEGER NOT NULL DEFAULT 0,
  invite_hash        TEXT,                       -- the one-time sign-in's hash; NULL = none
  invite_expires_at  INTEGER,
  totp_pending       TEXT,                       -- a replace in progress: <hex SHA-256 of totp_secret>:<sealed new secret>; NULL = none; ADDITIVE at stamp 1 (additive.go)
  sign_in_off_at     INTEGER,                    -- when an administrator turned this account's sign-in off; NULL = on; ADDITIVE at stamp 1 (additive.go)
  display_name       TEXT                        -- the name an administrator gave the account; NULL = none; ADDITIVE at stamp 1 (additive.go)
) STRICT, WITHOUT ROWID;
-- the last-admin rule reads the admins on every edit of an account's standing;
-- the partial index holds them alone, so it reads no other account; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX users_admins ON users(role) WHERE role = 'admin';
-- a one-time sign-in is found by its hash, by a caller who is not signed in; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX users_invite ON users(invite_hash) WHERE invite_hash IS NOT NULL;

CREATE TABLE user_source_roots (                 -- admin-set linked-share allowlist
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
  client_platform TEXT NOT NULL DEFAULT '',      -- macos | windows | linux | ios | android | cli
  push_relay      TEXT,                          -- the relay this device registered with; NULL = no push; ADDITIVE at stamp 1 (additive.go)
  push_handle     TEXT,                          -- the relay's handle for this device: a capability, never listed; ADDITIVE at stamp 1 (additive.go)
  push_key        BLOB,                          -- the device's X25519 public key (HPKE); ADDITIVE at stamp 1 (additive.go)
  push_tag        TEXT,                          -- opaque to the server, echoed in each message; NULL reads as ''; ADDITIVE at stamp 1 (additive.go)
  push_muted      TEXT,                          -- comma-separated kinds this device does not want; NULL reads as ''; ADDITIVE at stamp 1 (additive.go)
  active_at       INTEGER,                       -- a computer's last reported console activity; NULL = none; ADDITIVE at stamp 1 (additive.go)
  via_token       TEXT REFERENCES tokens(id) ON DELETE SET NULL, -- the token that approved this device's sign-in; NULL = none; ADDITIVE at stamp 1 (additive.go)
  kind            TEXT,                          -- 'web' = a browser's sign-in session (websessions.go); 'agent' = an AI app's connection (agentconnections.go); NULL = a device token; ADDITIVE at stamp 1 (additive.go)
  idle_until      INTEGER,                       -- a web session ends at this instant unless used; an agent connection nobody collected ends at it; NULL on a device token and a collected agent connection; ADDITIVE at stamp 1 (additive.go)
  expires_at      INTEGER,                       -- the sign-in ends at this instant whatever its use: always set on a web session; on a device token and an agent connection NULL = never (sessionlimit.go); ADDITIVE at stamp 1 (additive.go)
  elevated_until  INTEGER,                       -- a web session may make admin changes until this instant; NULL = never; ADDITIVE at stamp 1 (additive.go)
  keep            INTEGER,                       -- 1 = a web session kept on the signer's own computer, sliding; ADDITIVE at stamp 1 (additive.go)
  sign_in_method  TEXT,                          -- 'phone' = a computer a signed-in phone approved (desktopsignin.go); 'approved' = a browser or phone another device approved; 'password' = a web session the password signed in; 'handoff' = a web session one of the account's apps opened (websessions.go); 'provider' = a device token or web session the company login signed in (providersignin.go, identities.go); NULL = any other sign-in; ADDITIVE at stamp 1 (additive.go)
  approved_by_label TEXT,                        -- the approving device's label at the approval, or for an app a company login signed in by a typed code who approved it (MintProviderSignInAs); kept after that device goes; NULL = none; ADDITIVE at stamp 1 (additive.go)
  limited         INTEGER                        -- 1 = a web session whose expires_at is a fixed end no use moves (sessionlimit.go); NULL = none; ADDITIVE at stamp 1 (additive.go)
) STRICT, WITHOUT ROWID;

CREATE INDEX tokens_push ON tokens(username) WHERE push_handle IS NOT NULL;  -- ADDITIVE at stamp 1 (additive.go)
CREATE INDEX tokens_user ON tokens(username, created_at, id);  -- an account's tokens in order, read on every authenticated request; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX tokens_via ON tokens(via_token);  -- the foreign key's own lookup: deleting a token clears via_token on the tokens it approved; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX tokens_client ON tokens(client_version, username);  -- the distinct client versions and the accounts on one, for the accounts list's counts (userspage.go); ADDITIVE at stamp 1 (additive.go)

CREATE TABLE recovery_codes (                    -- each unused code keyed with the volume secret (twofactor.go)
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  sha256   TEXT NOT NULL,
  PRIMARY KEY (username, sha256)
) STRICT, WITHOUT ROWID;

CREATE TABLE shares (
  id            TEXT PRIMARY KEY,                -- base58 (shareid.IDLen, or 10 on older shares), ValidID-checked before any query
  owner         TEXT NOT NULL REFERENCES users,  -- RESTRICT: the API deletes shares before an account
  name          TEXT NOT NULL,
  name_lower    TEXT NOT NULL,                   -- ?q= search key
  folder        INTEGER NOT NULL DEFAULT 0,
  entry         TEXT NOT NULL DEFAULT '',        -- opens: page
  media         INTEGER NOT NULL DEFAULT 0,      -- opens: gallery
  listing       INTEGER NOT NULL DEFAULT 0,      -- opens: listing
  inbox         INTEGER NOT NULL DEFAULT 0,
  text          INTEGER NOT NULL DEFAULT 0,      -- a text share: one text file, opened as that file
  note          TEXT NOT NULL DEFAULT '',        -- inbox only
  closed        INTEGER NOT NULL DEFAULT 0,
  max_bytes     INTEGER NOT NULL DEFAULT 0,
  max_files     INTEGER NOT NULL DEFAULT 0,
  notify_off    INTEGER NOT NULL DEFAULT 0,
  seen_at       INTEGER,
  pinned_at     INTEGER,                         -- NULL = not pinned; the owner's own ordering, never an edit
  password_hash TEXT,                            -- NULL = no password
  password_gen  INTEGER NOT NULL DEFAULT 0,      -- bumps revoke access cookies
  created_at    INTEGER NOT NULL,
  modified_at   INTEGER,
  expires_at    INTEGER,
  bytes         INTEGER NOT NULL DEFAULT 0,      -- committed bytes, kept by the files triggers
  committed     INTEGER NOT NULL DEFAULT 0,      -- committed file count
  files         INTEGER NOT NULL DEFAULT 0,      -- including pending
  visitors      INTEGER NOT NULL DEFAULT 0,      -- distinct visitor tokens, kept by the visitors triggers
  password_sealed BLOB,                          -- the owner's readable copy (sealpw), bound to password_hash; NULL = none; ADDITIVE at stamp 1 (additive.go)
  links_off_at  INTEGER,                         -- NULL = links on; when the owner turned them off, never an edit; ADDITIVE at stamp 1 (additive.go)
  copying_from  TEXT,                            -- NULL = not a copy in progress; the original's id while a duplicate copies; ADDITIVE at stamp 1 (additive.go)
  grant_gen     INTEGER,                         -- bumps when grants change; NULL reads as 0; ADDITIVE at stamp 1 (additive.go)
  CHECK ((entry <> '') + media + listing <= 1),  -- one View answer, enforced by the database
  CHECK (text + inbox <= 1),                     -- a text share is never an inbox
  CHECK (text = 0 OR (entry = '' AND media = 0 AND listing = 0))  -- a text share opens as its file
) STRICT, WITHOUT ROWID;

-- inbox sits beside owner because every listing filters on it: without it an
-- offset skip reads a table row per skipped index entry to test the kind.
CREATE INDEX shares_owner_created ON shares(owner, inbox, created_at DESC, id DESC);
CREATE INDEX shares_owner_name    ON shares(owner, inbox, name_lower, created_at DESC, id DESC);
-- name search reads this one alone: bytes rides in it so the totals never touch the table; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX shares_owner_search  ON shares(owner, inbox, name_lower, created_at DESC, id DESC, bytes);
CREATE INDEX shares_expiring      ON shares(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX shares_created       ON shares(inbox, created_at DESC, id DESC);
-- the empty-share sweep runs every tick and matches almost nothing; the
-- partial index holds only the shares that are still waiting for a byte.
CREATE INDEX shares_empty         ON shares(created_at) WHERE committed = 0 AND inbox = 0;
-- the file limit on rows awaiting upload sums an owner's shares that hold
-- some, which this partial index holds alone; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX shares_pending       ON shares(owner) WHERE files > committed;
-- the boot removes the duplicates still copying when the last process
-- stopped, and matches almost nothing; the partial index holds them alone, so
-- a start does not read every share to find none; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX shares_copying       ON shares(copying_from) WHERE copying_from IS NOT NULL;

CREATE TABLE owner_stats (                       -- kept by triggers; usage and page totals in O(1)
  owner     TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,
  shares     INTEGER NOT NULL,
  bytes     INTEGER NOT NULL,
  committed INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE files (
  share_id        TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  path           TEXT NOT NULL,                  -- NFC relpath, the on-disk name under files/
  slug           TEXT NOT NULL,                  -- UUIDv4, the public token
  size           INTEGER NOT NULL,
  sha256         TEXT,                           -- NULL while pending
  mime           TEXT NOT NULL DEFAULT '',
  pending        INTEGER NOT NULL DEFAULT 0,
  committed_at   INTEGER,
  added_at       INTEGER,
  upload_session TEXT NOT NULL DEFAULT '',       -- the inbox's per-sender grouping
  declared_at    INTEGER,                        -- when the pending row was declared
  fold_key       TEXT,                           -- shareid.FoldPath(path), the case-folding lookup's key; ADDITIVE at stamp 1 (additive.go)
  zip_crc        TEXT,                           -- the CRC-32 a zip stream measured, bound to the bytes (zipcrc.go); ADDITIVE at stamp 1
  declared_by    TEXT,                           -- the grantee who declared the pending row, NULL for the owner (File.PendingDeclaredBy); ADDITIVE at stamp 1
  committed_by   TEXT,                           -- "<committed_at> <username>" of the grantee whose upload the committed row is, NULL for the owner's (committedBy); ADDITIVE at stamp 1
  PRIMARY KEY (share_id, path)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX files_slug ON files(share_id, slug);
CREATE INDEX files_pending ON files(declared_at) WHERE pending = 1;
CREATE INDEX files_committed ON files(share_id, committed_at) WHERE pending = 0;  -- the pusher's inbox reads; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX files_fold ON files(share_id, fold_key);  -- the case-folding lookups (casefold.go); ADDITIVE at stamp 1 (additive.go)
-- deleting an account takes its name off the rows it declared or committed
-- into other people's shares; the partial index holds those rows alone, so
-- the delete reads no file of an owner's own; ADDITIVE at stamp 1 (additive.go)
CREATE INDEX files_grantee ON files(declared_by, committed_by) WHERE declared_by IS NOT NULL OR committed_by IS NOT NULL;

CREATE TABLE folders (                           -- explicit empty-folder records
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  path    TEXT NOT NULL,
  fold_key TEXT,                                   -- shareid.FoldPath(path), as on files; ADDITIVE at stamp 1 (additive.go)
  PRIMARY KEY (share_id, path)
) STRICT, WITHOUT ROWID;

CREATE INDEX folders_fold ON folders(share_id, fold_key);  -- ADDITIVE at stamp 1 (additive.go)

CREATE TABLE scheduled (                         -- one scheduled change per field
  share_id       TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  kind          TEXT NOT NULL,                   -- 'password' | 'expiry'
  apply_at      INTEGER NOT NULL,
  clear         INTEGER NOT NULL DEFAULT 0,
  password_hash TEXT,
  expires_at    INTEGER,
  password_sealed BLOB,                          -- the owner's readable copy (sealpw), bound to password_hash; NULL = none; ADDITIVE at stamp 1 (additive.go)
  PRIMARY KEY (share_id, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX scheduled_due ON scheduled(apply_at);

CREATE TABLE share_sources (
  share_id       TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  source        TEXT NOT NULL,                   -- root-relative server path
  position      INTEGER NOT NULL,                -- order as added
  fixed         INTEGER NOT NULL DEFAULT 0,      -- 1 = shows only the 'fixed' source_paths rows
  revoked_at    INTEGER,                         -- set while the owner's allowlist no longer covers the source
  revoked_files INTEGER,                         -- entries the source listed when it was revoked; NULL = unreadable then
  PRIMARY KEY (share_id, source)
) STRICT, WITHOUT ROWID;

CREATE TABLE source_paths (                      -- the fixed list and the hidden list, source-relative
  share_id TEXT NOT NULL,
  source  TEXT NOT NULL,
  kind    TEXT NOT NULL,                         -- 'fixed' | 'hidden'
  rel     TEXT NOT NULL,
  PRIMARY KEY (share_id, source, kind, rel),
  FOREIGN KEY (share_id, source) REFERENCES share_sources ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE linked_slugs (                      -- a linked entry's slug survives hide and show
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  rel     TEXT NOT NULL,                         -- as listed (prefixed when several sources)
  slug    TEXT NOT NULL,
  PRIMARY KEY (share_id, rel)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX linked_slugs_slug ON linked_slugs(share_id, slug);

CREATE TABLE gallery (
  share_id     TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  slug        TEXT NOT NULL,
  width       INTEGER,
  height      INTEGER,
  duration_ms INTEGER,
  taken_at    INTEGER,
  PRIMARY KEY (share_id, slug)
) STRICT, WITHOUT ROWID;

CREATE TABLE changes (
  seq     INTEGER PRIMARY KEY AUTOINCREMENT,     -- the client cursor; never reused
  owner   TEXT NOT NULL,
  share_id TEXT NOT NULL,                         -- no FK: a deletion outlives its share
  deleted INTEGER NOT NULL,
  at      INTEGER NOT NULL
) STRICT;
CREATE INDEX changes_owner ON changes(owner, seq);
CREATE INDEX changes_share ON changes(share_id, seq);

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;

CREATE TRIGGER files_ai AFTER INSERT ON files BEGIN
  UPDATE shares SET files = files + 1,
    committed = committed + (new.pending = 0),
    bytes = bytes + CASE WHEN new.pending = 0 THEN new.size ELSE 0 END
  WHERE id = new.share_id;
END;
CREATE TRIGGER files_ad AFTER DELETE ON files BEGIN
  UPDATE shares SET files = files - 1,
    committed = committed - (old.pending = 0),
    bytes = bytes - CASE WHEN old.pending = 0 THEN old.size ELSE 0 END
  WHERE id = old.share_id;
END;
CREATE TRIGGER files_au AFTER UPDATE OF size, pending ON files BEGIN
  UPDATE shares SET
    committed = committed - (old.pending = 0) + (new.pending = 0),
    bytes = bytes - CASE WHEN old.pending = 0 THEN old.size ELSE 0 END
                  + CASE WHEN new.pending = 0 THEN new.size ELSE 0 END
  WHERE id = new.share_id;
END;
CREATE TRIGGER shares_ai AFTER INSERT ON shares BEGIN
  INSERT INTO owner_stats(owner, shares, bytes, committed) VALUES (new.owner, 1, new.bytes, new.committed)
  ON CONFLICT(owner) DO UPDATE SET shares = shares + 1, bytes = bytes + excluded.bytes, committed = committed + excluded.committed;
END;
CREATE TRIGGER shares_ad AFTER DELETE ON shares BEGIN
  UPDATE owner_stats SET shares = shares - 1, bytes = bytes - old.bytes, committed = committed - old.committed WHERE owner = old.owner;
END;
CREATE TRIGGER shares_au AFTER UPDATE OF bytes, committed ON shares BEGIN
  UPDATE owner_stats SET bytes = bytes - old.bytes + new.bytes, committed = committed - old.committed + new.committed WHERE owner = new.owner;
END;

CREATE TABLE visitors (                          -- one row per distinct visitor token, per share
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  token   BLOB NOT NULL,                         -- HMAC of the visitor cookie or of address plus User-Agent
  PRIMARY KEY (share_id, token)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER visitors_ai AFTER INSERT ON visitors BEGIN
  UPDATE shares SET visitors = visitors + 1 WHERE id = new.share_id;
END;
CREATE TRIGGER visitors_ad AFTER DELETE ON visitors BEGIN
  UPDATE shares SET visitors = visitors - 1 WHERE id = old.share_id;
END;

CREATE TABLE push_state (                        -- what the pusher has already announced; ADDITIVE at stamp 1 (additive.go)
  owner TEXT NOT NULL,                           -- '' = the server's own (the domain, the pusher's heartbeat)
  kind  TEXT NOT NULL,                           -- 'inbox' | 'revoke' | 'domain' | 'alive'
  value TEXT NOT NULL,                           -- the announcer's state
  PRIMARY KEY (owner, kind)
) STRICT, WITHOUT ROWID;

CREATE TABLE device_links (                      -- a desktop signing a phone in; one row per link; ADDITIVE at stamp 1 (additive.go)
  id              TEXT PRIMARY KEY,
  username        TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  minted_by_token TEXT NOT NULL REFERENCES tokens ON DELETE CASCADE,
  secret_hash     TEXT NOT NULL UNIQUE,
  minted_addr     TEXT NOT NULL,                 -- HMAC of the minting request's client address under the volume secret
  state           TEXT NOT NULL,                 -- minted | claimed | approved | spent | burned
  expires_at      INTEGER NOT NULL,              -- the unclaimed link's end, then the claim's
  window_ends_at  INTEGER NOT NULL,              -- renewals stop here
  created_at      INTEGER NOT NULL,
  claim_id        TEXT UNIQUE,
  claim_poll_hash TEXT,
  claim_label     TEXT,
  claim_platform  TEXT,
  claim_number    INTEGER,
  claim_same_addr INTEGER,
  claimed_at      INTEGER,
  stepped_up      INTEGER                        -- 1 when the mint proved the password (and code); NULL = not; ADDITIVE at stamp 1 (additive.go)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_links_user ON device_links(username);
CREATE INDEX device_links_minter ON device_links(minted_by_token);  -- the foreign key's own lookup: deleting a token deletes the links it minted; ADDITIVE at stamp 1 (additive.go)

CREATE TABLE file_links (                        -- a file's direct link, minted by its owner; ADDITIVE at stamp 1 (additive.go)
  file_key   TEXT PRIMARY KEY,                   -- shareid.NewFileKey; ValidFileKey-checked before any query
  share_id   TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  slug       TEXT NOT NULL,                      -- the file's slug in files or linked_slugs
  created_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX file_links_file ON file_links(share_id, slug);

CREATE TABLE sign_in_events (                    -- one audit row per computer a phone signed in (desktopsignin.go); ADDITIVE at stamp 1 (additive.go)
  id                INTEGER PRIMARY KEY,
  username          TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  at                INTEGER NOT NULL,
  token_id          TEXT,                        -- the computer's token; no reference, so the row outlives it
  label             TEXT NOT NULL,
  approver_token_id TEXT,                        -- the approving device's token; no reference, so the daily count survives its revoke
  approver_label    TEXT NOT NULL,
  addr_mark         TEXT NOT NULL                -- HMAC of the computer's address under the volume secret
) STRICT;
CREATE INDEX sign_in_events_approver ON sign_in_events(approver_token_id, at);
CREATE INDEX sign_in_events_user ON sign_in_events(username, at);

CREATE TABLE activity_spans (                    -- when a token's computer saw its owner, kept ActivitySpansFor (push.go); ADDITIVE at stamp 1 (additive.go)
  token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
  start_at INTEGER NOT NULL,
  end_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX activity_spans_token_end ON activity_spans(token_id, end_at);

-- Company login: providers, their tenants, bound identities, roster picks, daily sync runs and sign-in starts. ADDITIVE at stamp 1 (additive.go).
-- login_picks.left_at is when the daily sync first found the picked person gone from the directory; NULL = not gone.
-- groups.external_label, synced_at and sync_error describe the user group a group follows: its handle, its last good sync and the last sync's error.
-- login_providers.directory_state is the login's directory: 'connecting' (set up and filling) or 'active' (the authority on who is a member); NULL = none (directory.go).
-- login_providers.scim_token_hash is the SHA-256 of the login's SCIM token, scim_token_at when it was set, scim_last_request_at the last request it made, stamped at most once a minute (scim.go).
-- login_providers.scim_match_done is set when an administrator passed the match step with the directory's pushed people listed; NULL = owed; every move of the directory to or from none clears it, and so does a person pushed while it is not active whom activating would make an account for while an account the step lists remains (scimactivate.go).
CREATE TABLE login_providers (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL, issuer TEXT NOT NULL,
  client_id TEXT, client_secret_sealed BLOB, roster_token_sealed BLOB, enterprise_id TEXT,
  auto_create INTEGER NOT NULL DEFAULT 0, default_quota_bytes INTEGER NOT NULL,
  default_groups TEXT, enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
  verified_at INTEGER, pending_credentials_sealed BLOB, redirect_url TEXT, needs_redirect TEXT, match_done INTEGER,
  setup_link_hash TEXT UNIQUE, setup_link_expires_at INTEGER, unknown_since INTEGER, settings TEXT,
  directory_state TEXT, scim_token_hash TEXT, scim_token_at INTEGER, scim_last_request_at INTEGER, scim_match_done INTEGER,
  slack_signing_sealed BLOB, slack_signing_at INTEGER
) STRICT, WITHOUT ROWID;
CREATE TABLE login_provider_tenants (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  tenant TEXT NOT NULL, label TEXT NOT NULL, PRIMARY KEY (provider_id, tenant)
) STRICT, WITHOUT ROWID;
CREATE TABLE user_identities (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE RESTRICT,
  subject TEXT NOT NULL,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  email TEXT, display_name TEXT, bound_at INTEGER NOT NULL,
  last_check_at INTEGER, last_check TEXT, slack_event_id TEXT, slack_check_due INTEGER,
  PRIMARY KEY (provider_id, subject), UNIQUE (provider_id, username)
) STRICT, WITHOUT ROWID;
CREATE INDEX user_identities_user ON user_identities(username);
CREATE INDEX user_identities_name ON user_identities(username, display_name);  -- every identity's display name in one index scan, for the accounts search (userspage.go)
CREATE INDEX user_identities_due ON user_identities(provider_id, last_check_at);
CREATE INDEX user_identities_slack_due ON user_identities(slack_check_due) WHERE slack_check_due IS NOT NULL;
CREATE TABLE login_picks (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  subject TEXT NOT NULL, display_name TEXT, email TEXT, quota_bytes INTEGER NOT NULL,
  picked_by TEXT NOT NULL, picked_at INTEGER NOT NULL, messaged_at INTEGER,
  left_at INTEGER,
  PRIMARY KEY (provider_id, subject)
) STRICT, WITHOUT ROWID;
-- login_syncs keeps the newest 60 runs of each login's daily sync (loginsync.go).
CREATE TABLE login_syncs (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  started_at INTEGER NOT NULL, finished_at INTEGER, complete INTEGER NOT NULL DEFAULT 0,
  members INTEGER NOT NULL DEFAULT 0, signed_out INTEGER NOT NULL DEFAULT 0,
  picks_left INTEGER NOT NULL DEFAULT 0, error TEXT,
  PRIMARY KEY (provider_id, started_at)
) STRICT, WITHOUT ROWID;
CREATE TABLE login_starts (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL, pkce_verifier_sealed BLOB,
  purpose TEXT NOT NULL, username TEXT REFERENCES users ON DELETE CASCADE,
  keep INTEGER NOT NULL, verified_subject TEXT, verified_email TEXT, verified_name TEXT,
  next_step TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  device_request TEXT, pending_digest TEXT
) STRICT, WITHOUT ROWID;
-- the two foreign keys' own lookups: deleting an account or a login deletes its starts
CREATE INDEX login_starts_user ON login_starts(username);
CREATE INDEX login_starts_provider ON login_starts(provider_id);

-- Sharing with people: groups, grants, events, change feed and notices. ADDITIVE at stamp 1 (additive.go).
-- grant_changes.notify is 1 on a grant row made with Notify on: the desktop apps' signal.
-- grant_changes.actor names, on such a row, the person whose grant owes the notice.
CREATE TABLE groups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, name_fold TEXT NOT NULL UNIQUE,
  builtin TEXT, enabled INTEGER NOT NULL DEFAULT 1,
  provider_id TEXT REFERENCES login_providers ON DELETE SET NULL, external_id TEXT,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  external_label TEXT, synced_at INTEGER, sync_error TEXT,
  CHECK (builtin IS NULL OR builtin = 'everyone'), CHECK (builtin IS NOT NULL OR enabled = 1)
) STRICT, WITHOUT ROWID;
CREATE INDEX groups_provider ON groups(provider_id);  -- the groups that follow a login, and the foreign key's own lookup
CREATE TABLE group_members (
  group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  added_at INTEGER NOT NULL, added_by TEXT NOT NULL, PRIMARY KEY (group_id, username)
) STRICT, WITHOUT ROWID;
CREATE INDEX group_members_user ON group_members(username, group_id);
CREATE INDEX group_members_by ON group_members(added_by);  -- deleting an account takes its name off the members it added
CREATE TABLE share_user_grants (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  can_add INTEGER NOT NULL, can_edit INTEGER NOT NULL, can_share INTEGER NOT NULL,
  granted_by TEXT NOT NULL, granted_at INTEGER NOT NULL,
  PRIMARY KEY (share_id, username)
) STRICT, WITHOUT ROWID;
CREATE INDEX share_user_grants_user ON share_user_grants(username, granted_at);
CREATE INDEX share_user_grants_by ON share_user_grants(granted_by);  -- deleting an account hands the grants it added to each share's owner
CREATE TABLE share_group_grants (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES groups ON DELETE CASCADE,
  can_add INTEGER NOT NULL, can_edit INTEGER NOT NULL, can_share INTEGER NOT NULL,
  granted_by TEXT NOT NULL, granted_at INTEGER NOT NULL,
  PRIMARY KEY (share_id, group_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX share_group_grants_group ON share_group_grants(group_id, granted_at);
CREATE INDEX share_group_grants_by ON share_group_grants(granted_by);  -- deleting an account hands the grants it added to each share's owner
CREATE TABLE share_events (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE, seq INTEGER NOT NULL,
  at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
  PRIMARY KEY (share_id, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX share_events_at ON share_events(at);
CREATE TABLE grant_changes (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, grantee TEXT NOT NULL, share_id TEXT NOT NULL,
  kind TEXT NOT NULL, at INTEGER NOT NULL,
  notify INTEGER NOT NULL DEFAULT 0, actor TEXT
) STRICT;
CREATE INDEX grant_changes_grantee ON grant_changes(grantee, seq);
CREATE INDEX grant_changes_share ON grant_changes(share_id, seq);
CREATE TABLE share_notices (
  share_id TEXT NOT NULL REFERENCES shares ON DELETE CASCADE,
  username TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  kind TEXT NOT NULL, actor TEXT NOT NULL, slack INTEGER NOT NULL DEFAULT 0, at INTEGER NOT NULL,
  PRIMARY KEY (share_id, username, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX share_notices_at ON share_notices(at, share_id, username, kind);
CREATE INDEX share_notices_user ON share_notices(username);  -- the foreign key's own lookup: deleting an account deletes the notices owed to it

-- SCIM provisioning: the people and groups a login's directory pushes (scim.go). ADDITIVE at stamp 1 (additive.go).
-- scim_users.subject is the pushed match value a sign-in proves, set once; state is NULL (OK), 'no-id' or 'conflict'; conflict_reason is why a conflict was raised, 'match' (the match value moved off the subject) or 'returned' (active again after 30 days inactive under the userName match); inactive_since is when active last turned false; email_type is the type the email was pushed with, NULL when it came with none.
-- scim_groups.group_id is the HyperDrop group that follows the pushed group; NULL while there is none.
CREATE TABLE scim_users (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  id TEXT NOT NULL, external_id TEXT, user_name TEXT NOT NULL, user_name_fold TEXT NOT NULL,
  display_name TEXT, given_name TEXT, family_name TEXT, formatted TEXT, email TEXT,
  active INTEGER NOT NULL, subject TEXT, state TEXT, inactive_since INTEGER,
  created_at INTEGER NOT NULL, modified_at INTEGER NOT NULL, conflict_reason TEXT, email_type TEXT,
  PRIMARY KEY (provider_id, id), UNIQUE (provider_id, user_name_fold)
) STRICT, WITHOUT ROWID;
CREATE INDEX scim_users_external ON scim_users(provider_id, external_id);
CREATE INDEX scim_users_subject ON scim_users(provider_id, subject);
CREATE TABLE scim_groups (
  provider_id TEXT NOT NULL REFERENCES login_providers ON DELETE CASCADE,
  id TEXT NOT NULL, external_id TEXT, display_name TEXT NOT NULL, display_fold TEXT NOT NULL,
  group_id TEXT REFERENCES groups ON DELETE SET NULL,
  created_at INTEGER NOT NULL, modified_at INTEGER NOT NULL,
  PRIMARY KEY (provider_id, id), UNIQUE (provider_id, display_fold)
) STRICT, WITHOUT ROWID;
CREATE INDEX scim_groups_group ON scim_groups(group_id);
CREATE TABLE scim_group_members (
  provider_id TEXT NOT NULL, scim_group_id TEXT NOT NULL, scim_user_id TEXT NOT NULL,
  PRIMARY KEY (provider_id, scim_group_id, scim_user_id),
  FOREIGN KEY (provider_id, scim_group_id) REFERENCES scim_groups ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX scim_group_members_user ON scim_group_members(provider_id, scim_user_id);

CREATE TABLE play_places (                       -- where an account stopped in a video or sound; ADDITIVE at stamp 1 (additive.go)
  username     TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  share_id     TEXT NOT NULL,                    -- no reference: a share's delete queues its places (play_places_gone) instead of removing them itself
  slug         TEXT NOT NULL,                    -- the file's slug in files or linked_slugs
  size         INTEGER NOT NULL,                 -- with committed_ms, the version of the file the place is in
  committed_ms INTEGER NOT NULL,
  at_ms        INTEGER NOT NULL,                 -- 0 = finished or started over
  saved_at     INTEGER NOT NULL,                 -- when the person stopped, by this server's clock
  PRIMARY KEY (username, share_id, slug)
) STRICT, WITHOUT ROWID;
CREATE INDEX play_places_share ON play_places(share_id);
CREATE INDEX play_places_saved ON play_places(saved_at);
CREATE INDEX play_places_user ON play_places(username, saved_at);
CREATE TABLE play_places_gone (                  -- a deleted share whose places are still to go (PruneGonePlayPlaces); ADDITIVE at stamp 1 (additive.go)
  share_id TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;
`
