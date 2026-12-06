package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Schema migrations.
//
// The schema version lives in SQLite's user_version pragma. Every migration runs in its
// own transaction together with the version bump, so a crash leaves the database at the
// previous or the next version, never in between. Before migrating an existing database
// a consistent copy is written to <data>/backups/, which is what an operator restores if
// an upgrade has to be rolled back.
//
// Rules for adding a migration (see CONTRIBUTING.md):
//   - append to the list; never edit or reorder a migration that has been released;
//   - only additive or data-preserving changes; a column that is no longer used stays;
//   - anything slow (reading every blob, re-indexing) belongs in a background job that
//     the migration only enqueues, so that startup stays fast.

type migration struct {
	name string
	sql  string
	fn   func(tx *sql.Tx) error // optional, runs after sql
}

var migrations = []migration{
	{name: "baseline", sql: schemaV1},
	{name: "streamed storage, IMAP CONDSTORE/QRESYNC and indexed search", sql: `
ALTER TABLE messages ADD COLUMN hdr_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN header BLOB;
ALTER TABLE messages ADD COLUMN modseq INTEGER NOT NULL DEFAULT 1;
ALTER TABLE messages ADD COLUMN sent_date INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN to_addrs TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN spam TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN indexed INTEGER NOT NULL DEFAULT 0;
CREATE INDEX messages_mailbox_uid ON messages(mailbox_id, uid);
CREATE INDEX messages_mailbox_modseq ON messages(mailbox_id, modseq);
CREATE INDEX messages_unindexed ON messages(indexed) WHERE indexed=0;

ALTER TABLE mailboxes ADD COLUMN highest_modseq INTEGER NOT NULL DEFAULT 1;
-- Expunges older than this mod-sequence are no longer individually remembered.
ALTER TABLE mailboxes ADD COLUMN expunge_floor INTEGER NOT NULL DEFAULT 0;

-- Tombstones for QRESYNC: which UIDs disappeared at which mod-sequence.
CREATE TABLE expunged (
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid INTEGER NOT NULL,
  modseq INTEGER NOT NULL,
  expunged_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, uid)
);
CREATE INDEX expunged_modseq ON expunged(mailbox_id, modseq);

-- Text extracted at delivery so that SEARCH never has to open message files.
CREATE TABLE message_text (
  id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  hdrs TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT ''
);
CREATE VIRTUAL TABLE message_fts USING fts5(hdrs, body, content='message_text', content_rowid='id', tokenize='trigram');
CREATE TRIGGER message_text_ai AFTER INSERT ON message_text BEGIN
  INSERT INTO message_fts(rowid, hdrs, body) VALUES (new.id, new.hdrs, new.body);
END;
CREATE TRIGGER message_text_ad AFTER DELETE ON message_text BEGIN
  INSERT INTO message_fts(message_fts, rowid, hdrs, body) VALUES ('delete', old.id, old.hdrs, old.body);
END;
CREATE TRIGGER message_text_au AFTER UPDATE ON message_text BEGIN
  INSERT INTO message_fts(message_fts, rowid, hdrs, body) VALUES ('delete', old.id, old.hdrs, old.body);
  INSERT INTO message_fts(rowid, hdrs, body) VALUES (new.id, new.hdrs, new.body);
END;

-- Blobs that lost their last reference; removed by the sweeper after a grace period.
CREATE TABLE blob_gc (
  id TEXT PRIMARY KEY,
  since INTEGER NOT NULL
);
`},
	{name: "IP bans, greylisting and sender blocklist", sql: `
CREATE TABLE ip_bans (
  key TEXT PRIMARY KEY,          -- an IPv4 address or an IPv6 /64 in CIDR form
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,   -- 0 = permanent (manual)
  count INTEGER NOT NULL DEFAULT 1,
  manual INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE greylist (
  key TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  passed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE sender_blocks (
  id INTEGER PRIMARY KEY,
  pattern TEXT NOT NULL UNIQUE COLLATE NOCASE,  -- user@example.com or @example.com
  created_at INTEGER NOT NULL
);
`},
	{name: "outbound TLS policy", sql: `
ALTER TABLE outbound ADD COLUMN tls TEXT NOT NULL DEFAULT '';
CREATE TABLE mta_sts_cache (
  domain TEXT PRIMARY KEY COLLATE NOCASE,
  policy_id TEXT NOT NULL,
  policy TEXT NOT NULL,
  fetched_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
`},
	{name: "per-user UI language", sql: `
-- A BCP 47 tag such as en or zh-CN; empty follows the browser.
ALTER TABLE users ADD COLUMN lang TEXT NOT NULL DEFAULT '';
`},
}

// schemaVersion is the version a database has after all migrations ran.
func schemaVersion() int { return len(migrations) }

func userVersion(q interface{ QueryRow(string, ...any) *sql.Row }) (int, error) {
	var v int
	err := q.QueryRow(`PRAGMA user_version`).Scan(&v)
	return v, err
}

// migrate brings the database up to the current schema. dataDir is where backups go.
func migrate(db *sql.DB, dataDir string) error {
	cur, err := userVersion(db)
	if err != nil {
		return err
	}
	latest := schemaVersion()
	if cur > latest {
		return fmt.Errorf("database schema version %d is newer than this build understands (%d): "+
			"run a newer domailm, or restore the backup taken before the upgrade from %s",
			cur, latest, filepath.Join(dataDir, "backups"))
	}
	if cur == latest {
		return nil
	}
	if cur > 0 || hasTables(db) {
		path, err := backupDB(db, dataDir, fmt.Sprintf("pre-v%d", latest))
		if err != nil {
			return fmt.Errorf("backup before migrating: %w", err)
		}
		log.Printf("database backup before upgrade: %s", path)
	}
	for v := cur; v < latest; v++ {
		m := migrations[v]
		start := time.Now()
		if err := runMigration(db, v+1, m); err != nil {
			return fmt.Errorf("migration %d (%s): %w", v+1, m.name, err)
		}
		log.Printf("database migrated to v%d (%s) in %s", v+1, m.name, time.Since(start).Round(time.Millisecond))
	}
	return nil
}

func runMigration(db *sql.DB, version int, m migration) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if m.sql != "" {
		if _, err := tx.Exec(m.sql); err != nil {
			return err
		}
	}
	if m.fn != nil {
		if err := m.fn(tx); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version)); err != nil {
		return err
	}
	return tx.Commit()
}

func hasTables(db *sql.DB) bool {
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table'`).Scan(&n)
	return n > 0
}

// backupDB writes a consistent copy of the live database to <data>/backups and returns
// its path. It is safe to run while the server is handling mail.
func backupDB(db *sql.DB, dataDir, label string) (string, error) {
	dir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("domailm-%s-%s.db", time.Now().UTC().Format("20060102T150405Z"), label))
	return path, backupDBTo(db, path)
}

func backupDBTo(db *sql.DB, path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// schemaV1 is the schema of the first release, kept verbatim so that a database created
// by it and a fresh one end up identical after the later migrations.
const schemaV1 = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL DEFAULT '',
  default_address TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  password_hash TEXT NOT NULL DEFAULT '',
  is_admin INTEGER NOT NULL DEFAULT 0,
  oidc_sub TEXT NOT NULL DEFAULT '',
  oidc_match TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  rewrite_reply_from INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  via TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_passwords (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  include_subdomains INTEGER NOT NULL DEFAULT 1,
  dkim_selector TEXT NOT NULL,
  dkim_key_pem TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
  id INTEGER PRIMARY KEY,
  pattern TEXT NOT NULL UNIQUE COLLATE NOCASE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  keep_owner_copy INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS autoreplies (
  id INTEGER PRIMARY KEY,
  pattern TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL DEFAULT 1,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  interval_hours INTEGER NOT NULL DEFAULT 24,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS autoreply_log (
  autoreply_id INTEGER NOT NULL REFERENCES autoreplies(id) ON DELETE CASCADE,
  sender TEXT NOT NULL COLLATE NOCASE,
  last_sent INTEGER NOT NULL,
  PRIMARY KEY (autoreply_id, sender)
);

CREATE TABLE IF NOT EXISTS mailboxes (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  uidvalidity INTEGER NOT NULL,
  uidnext INTEGER NOT NULL DEFAULT 1,
  subscribed INTEGER NOT NULL DEFAULT 1,
  UNIQUE (user_id, name)
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY,
  mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid INTEGER NOT NULL,
  flags TEXT NOT NULL DEFAULT '',
  internal_date INTEGER NOT NULL,
  size INTEGER NOT NULL,
  blob_id TEXT NOT NULL,
  rcpt_to TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  mail_from TEXT NOT NULL DEFAULT '',
  from_addr TEXT NOT NULL DEFAULT '',
  from_name TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  message_id TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  ai_reason TEXT NOT NULL DEFAULT '',
  auth TEXT NOT NULL DEFAULT '',
  UNIQUE (mailbox_id, uid)
);
CREATE INDEX IF NOT EXISTS messages_msgid ON messages(message_id);
CREATE INDEX IF NOT EXISTS messages_blob ON messages(blob_id);

CREATE TABLE IF NOT EXISTS outbound (
  id INTEGER PRIMARY KEY,
  mail_from TEXT NOT NULL,
  rcpt_to TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS outbound_due ON outbound(status, next_attempt);

CREATE TABLE IF NOT EXISTS ai_exceptions (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,            -- 'sender' or 'topic'
  value TEXT NOT NULL,
  mailbox TEXT NOT NULL DEFAULT 'INBOX',
  created_at INTEGER NOT NULL
);

-- Which sender domains have written to each of a user's addresses. state: 0 unexpected,
-- 1 expected, 2 confirmed leak.
CREATE TABLE IF NOT EXISTS address_senders (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  address TEXT NOT NULL COLLATE NOCASE,
  domain TEXT NOT NULL COLLATE NOCASE,
  state INTEGER NOT NULL DEFAULT 0,
  count INTEGER NOT NULL DEFAULT 0,
  unverified INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (user_id, address, domain)
);

CREATE TABLE IF NOT EXISTS address_prefs (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  address TEXT NOT NULL COLLATE NOCASE,
  open INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, address)
);
`
