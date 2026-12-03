package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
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

type Store struct {
	db  *sql.DB
	dir string
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "domailm.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("init schema: %w", err)
	}
	s := &Store{db: db, dir: dir}
	if err := s.backfillAddressSenders(); err != nil {
		return nil, fmt.Errorf("address backfill: %w", err)
	}
	return s, nil
}

func now() int64 { return time.Now().Unix() }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------- settings ----------

func (s *Store) Get(key string) string {
	var v string
	s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

func (s *Store) GetDefault(key, def string) string {
	if v := s.Get(key); v != "" {
		return v
	}
	return def
}

func (s *Store) Set(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---------- tokens ----------

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// ---------- users ----------

type User struct {
	ID               int64
	Username         string
	DisplayName      string
	DefaultAddress   string
	PasswordHash     string
	IsAdmin          bool
	OIDCSub          string
	OIDCMatch        string
	RewriteReplyFrom bool
}

const userCols = `id, username, display_name, default_address, password_hash, is_admin, oidc_sub, oidc_match, rewrite_reply_from`

type scanner interface{ Scan(...any) error }

func scanUser(r scanner) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.DefaultAddress, &u.PasswordHash, &u.IsAdmin, &u.OIDCSub, &u.OIDCMatch, &u.RewriteReplyFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) UserByID(id int64) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// UserByLogin finds a user by username or default address.
func (s *Store) UserByLogin(login string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username=? OR (default_address<>'' AND default_address=?) LIMIT 1`, login, login))
}

func (s *Store) UserByOIDCSub(sub string) (*User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE oidc_sub=?`, sub))
}

func (s *Store) UserByOIDCMatch(candidates ...string) (*User, error) {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE oidc_match=? AND oidc_sub=''`, c))
		if err != nil || u != nil {
			return u, err
		}
	}
	return nil, nil
}

func (s *Store) Users() ([]*User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CountUsers() int {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n
}

var defaultMailboxes = []string{"INBOX", "Sent", "Drafts", "Junk", "Trash", "Archive"}

func (s *Store) CreateUser(u *User) error {
	res, err := s.db.Exec(`INSERT INTO users(username, display_name, default_address, password_hash, is_admin, oidc_match, created_at) VALUES(?,?,?,?,?,?,?)`,
		u.Username, u.DisplayName, u.DefaultAddress, u.PasswordHash, b2i(u.IsAdmin), u.OIDCMatch, now())
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	u.RewriteReplyFrom = true
	for _, name := range defaultMailboxes {
		if _, err := s.EnsureMailbox(u.ID, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateUser(u *User) error {
	_, err := s.db.Exec(`UPDATE users SET display_name=?, default_address=?, password_hash=?, is_admin=?, oidc_sub=?, oidc_match=?, rewrite_reply_from=? WHERE id=?`,
		u.DisplayName, u.DefaultAddress, u.PasswordHash, b2i(u.IsAdmin), u.OIDCSub, u.OIDCMatch, b2i(u.RewriteReplyFrom), u.ID)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE owner_id=?`, id).Scan(&n)
	if n > 0 {
		return errors.New("该用户是某个域名的所有者，不能删除")
	}
	blobs, err := s.blobsOf(`SELECT DISTINCT m.blob_id FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE b.user_id=?`, id)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id); err != nil {
		return err
	}
	s.gcBlobs(blobs)
	return nil
}

// ---------- sessions ----------

func (s *Store) CreateSession(userID int64, via string, ttl time.Duration) (string, error) {
	tok := randomToken(32)
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash, user_id, via, expires_at) VALUES(?,?,?,?)`, hashToken(tok), userID, via, time.Now().Add(ttl).Unix())
	return tok, err
}

func (s *Store) SessionUser(tok string) (*User, string, error) {
	var uid int64
	var via string
	err := s.db.QueryRow(`SELECT user_id, via FROM sessions WHERE token_hash=? AND expires_at>?`, hashToken(tok), now()).Scan(&uid, &via)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	u, err := s.UserByID(uid)
	return u, via, err
}

func (s *Store) DeleteSession(tok string) {
	s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(tok))
}

func (s *Store) PurgeSessions() {
	s.db.Exec(`DELETE FROM sessions WHERE expires_at<=?`, now())
}

// ---------- app passwords ----------

type AppPassword struct {
	ID       int64
	Name     string
	Created  time.Time
	LastUsed time.Time
}

// CreateAppPassword returns the plaintext password, shown to the user once.
func (s *Store) CreateAppPassword(userID int64, name string) (string, error) {
	// 20 random bytes -> 32 base32 chars; high entropy, so a plain SHA-256 is a safe verifier.
	pw := randomToken(20)
	_, err := s.db.Exec(`INSERT INTO app_passwords(user_id, name, hash, created_at) VALUES(?,?,?,?)`, userID, name, hashToken(pw), now())
	return pw, err
}

func (s *Store) AppPasswords(userID int64) ([]AppPassword, error) {
	rows, err := s.db.Query(`SELECT id, name, created_at, last_used_at FROM app_passwords WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppPassword
	for rows.Next() {
		var a AppPassword
		var c, l int64
		if err := rows.Scan(&a.ID, &a.Name, &c, &l); err != nil {
			return nil, err
		}
		a.Created = time.Unix(c, 0)
		if l > 0 {
			a.LastUsed = time.Unix(l, 0)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAppPassword(userID, id int64) error {
	_, err := s.db.Exec(`DELETE FROM app_passwords WHERE id=? AND user_id=?`, id, userID)
	return err
}

// AuthAppPassword checks a mail-client login. Spaces and dashes in the password are ignored
// so that it can be displayed in groups.
func (s *Store) AuthAppPassword(login, password string) (*User, error) {
	u, err := s.UserByLogin(strings.TrimSpace(login))
	if err != nil || u == nil {
		return nil, err
	}
	pw := strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(password))
	res, err := s.db.Exec(`UPDATE app_passwords SET last_used_at=? WHERE user_id=? AND hash=?`, now(), u.ID, hashToken(pw))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil
	}
	return u, nil
}

// ---------- domains ----------

type Domain struct {
	ID                int64
	Name              string
	OwnerID           int64
	IncludeSubdomains bool
	DKIMSelector      string
	DKIMKeyPEM        string
}

const domainCols = `id, name, owner_id, include_subdomains, dkim_selector, dkim_key_pem`

func scanDomain(r scanner) (*Domain, error) {
	d := &Domain{}
	err := r.Scan(&d.ID, &d.Name, &d.OwnerID, &d.IncludeSubdomains, &d.DKIMSelector, &d.DKIMKeyPEM)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

func (s *Store) Domains() ([]*Domain, error) {
	rows, err := s.db.Query(`SELECT ` + domainCols + ` FROM domains ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DomainByID(id int64) (*Domain, error) {
	return scanDomain(s.db.QueryRow(`SELECT `+domainCols+` FROM domains WHERE id=?`, id))
}

func (s *Store) CreateDomain(d *Domain) error {
	res, err := s.db.Exec(`INSERT INTO domains(name, owner_id, include_subdomains, dkim_selector, dkim_key_pem, created_at) VALUES(?,?,?,?,?,?)`,
		d.Name, d.OwnerID, b2i(d.IncludeSubdomains), d.DKIMSelector, d.DKIMKeyPEM, now())
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateDomain(d *Domain) error {
	_, err := s.db.Exec(`UPDATE domains SET owner_id=?, include_subdomains=? WHERE id=?`, d.OwnerID, b2i(d.IncludeSubdomains), d.ID)
	return err
}

func (s *Store) DeleteDomain(id int64) error {
	_, err := s.db.Exec(`DELETE FROM domains WHERE id=?`, id)
	return err
}

// ---------- routes & auto-replies ----------

type Route struct {
	ID            int64
	Pattern       string
	UserID        int64
	Username      string
	KeepOwnerCopy bool
}

func (s *Store) Routes() ([]*Route, error) {
	rows, err := s.db.Query(`SELECT r.id, r.pattern, r.user_id, u.username, r.keep_owner_copy FROM routes r JOIN users u ON u.id=r.user_id ORDER BY r.pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Route
	for rows.Next() {
		r := &Route{}
		if err := rows.Scan(&r.ID, &r.Pattern, &r.UserID, &r.Username, &r.KeepOwnerCopy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateRoute(pattern string, userID int64, keepCopy bool) error {
	_, err := s.db.Exec(`INSERT INTO routes(pattern, user_id, keep_owner_copy, created_at) VALUES(?,?,?,?)`, pattern, userID, b2i(keepCopy), now())
	return err
}

func (s *Store) DeleteRoute(id int64) error {
	_, err := s.db.Exec(`DELETE FROM routes WHERE id=?`, id)
	return err
}

type AutoReply struct {
	ID            int64
	Pattern       string
	Enabled       bool
	Subject       string
	Body          string
	IntervalHours int
}

func (s *Store) AutoReplies() ([]*AutoReply, error) {
	rows, err := s.db.Query(`SELECT id, pattern, enabled, subject, body, interval_hours FROM autoreplies ORDER BY pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AutoReply
	for rows.Next() {
		a := &AutoReply{}
		if err := rows.Scan(&a.ID, &a.Pattern, &a.Enabled, &a.Subject, &a.Body, &a.IntervalHours); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveAutoReply(a *AutoReply) error {
	if a.ID == 0 {
		_, err := s.db.Exec(`INSERT INTO autoreplies(pattern, enabled, subject, body, interval_hours, created_at) VALUES(?,?,?,?,?,?)`,
			a.Pattern, b2i(a.Enabled), a.Subject, a.Body, a.IntervalHours, now())
		return err
	}
	_, err := s.db.Exec(`UPDATE autoreplies SET pattern=?, enabled=?, subject=?, body=?, interval_hours=? WHERE id=?`,
		a.Pattern, b2i(a.Enabled), a.Subject, a.Body, a.IntervalHours, a.ID)
	return err
}

func (s *Store) DeleteAutoReply(id int64) error {
	_, err := s.db.Exec(`DELETE FROM autoreplies WHERE id=?`, id)
	return err
}

// AutoReplyDue records a reply to sender and reports whether one should be sent now.
func (s *Store) AutoReplyDue(a *AutoReply, sender string) bool {
	var last int64
	s.db.QueryRow(`SELECT last_sent FROM autoreply_log WHERE autoreply_id=? AND sender=?`, a.ID, sender).Scan(&last)
	if last > 0 && now()-last < int64(a.IntervalHours)*3600 {
		return false
	}
	s.db.Exec(`INSERT INTO autoreply_log(autoreply_id, sender, last_sent) VALUES(?,?,?) ON CONFLICT(autoreply_id, sender) DO UPDATE SET last_sent=excluded.last_sent`, a.ID, sender, now())
	return true
}

// ---------- blobs ----------

func (s *Store) blobPath(id string) string {
	return filepath.Join(s.dir, "blobs", id[:2], id)
}

func (s *Store) PutBlob(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])
	p := s.blobPath(id)
	if _, err := os.Stat(p); err == nil {
		return id, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	tmp := p + ".tmp" + randomToken(4)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	return id, os.Rename(tmp, p)
}

func (s *Store) GetBlob(id string) ([]byte, error) {
	if len(id) < 3 {
		return nil, errors.New("bad blob id")
	}
	return os.ReadFile(s.blobPath(id))
}

func (s *Store) blobsOf(query string, args ...any) ([]string, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// gcBlobs removes blob files that no message or queued mail references any more.
func (s *Store) gcBlobs(ids []string) {
	for _, id := range ids {
		var n int
		err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM messages WHERE blob_id=?) + (SELECT COUNT(*) FROM outbound WHERE blob_id=? AND status='queued')`, id, id).Scan(&n)
		if err == nil && n == 0 {
			os.Remove(s.blobPath(id))
		}
	}
}

// ---------- AI classification exceptions ----------

// AIException overrides where a message is filed, whatever category it gets.
// Kind "sender": Value is an address or "@domain", matched without asking the model.
// Kind "topic": Value describes a kind of mail in plain language; the model decides.
type AIException struct {
	ID      int64
	Kind    string
	Value   string
	Mailbox string
}

func (s *Store) AIExceptions() ([]*AIException, error) {
	rows, err := s.db.Query(`SELECT id, kind, value, mailbox FROM ai_exceptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AIException
	for rows.Next() {
		e := &AIException{}
		if err := rows.Scan(&e.ID, &e.Kind, &e.Value, &e.Mailbox); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) CreateAIException(e *AIException) error {
	_, err := s.db.Exec(`INSERT INTO ai_exceptions(kind, value, mailbox, created_at) VALUES(?,?,?,?)`, e.Kind, e.Value, e.Mailbox, now())
	return err
}

func (s *Store) DeleteAIException(id int64) error {
	_, err := s.db.Exec(`DELETE FROM ai_exceptions WHERE id=?`, id)
	return err
}
