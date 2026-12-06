package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db       *sql.DB
	dir      string
	spoolDir string
	blobs    BlobStore

	// gcMu keeps the blob sweeper from deleting a blob between the moment a delivery
	// finds it already stored (identical content) and the moment its row is committed.
	gcMu sync.RWMutex
}

// OpenStore opens the data directory for a server or a maintenance command that owns
// it: the database is migrated to the current schema and leftover spool files are
// removed. blobs is where message files live; nil means <dir>/blobs on local disk.
func OpenStore(dir string, blobs BlobStore) (*Store, error) {
	s, err := openStore(dir, blobs)
	if err != nil {
		return nil, err
	}
	cleanSpool(s.spoolDir)
	if err := migrate(s.db, dir); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkBackend(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.backfillAddressSenders(); err != nil {
		s.Close()
		return nil, fmt.Errorf("address backfill: %w", err)
	}
	return s, nil
}

// OpenStoreShared opens a data directory that a running server may own, for commands
// such as `domailm ban` and `domailm backup`. It never migrates: the schema must already
// be the one this build expects.
func OpenStoreShared(dir string) (*Store, error) {
	if _, err := os.Stat(filepath.Join(dir, "domailm.db")); err != nil {
		return nil, fmt.Errorf("no database in %s: %w", dir, err)
	}
	s, err := openStore(dir, nil)
	if err != nil {
		return nil, err
	}
	v, err := userVersion(s.db)
	if err != nil {
		s.Close()
		return nil, err
	}
	if v != schemaVersion() {
		s.Close()
		return nil, fmt.Errorf("database schema is v%d but this build expects v%d; start the matching server version or run `domailm migrate` first", v, schemaVersion())
	}
	return s, nil
}

func openStore(dir string, blobs BlobStore) (*Store, error) {
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		return nil, err
	}
	if blobs == nil {
		lb, err := newLocalBlobs(dir)
		if err != nil {
			return nil, err
		}
		blobs = lb
	}
	// synchronous=FULL: a transaction is on disk before COMMIT returns, so a message
	// acknowledged with 250 OK survives a power cut. NORMAL would only protect against
	// corruption, not against losing the last commits.
	dsn := "file:" + filepath.Join(dir, "domailm.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, dir: dir, spoolDir: spool, blobs: blobs}, nil
}

// checkBackend refuses to start against a blob store that does not hold this
// database's mail, which would make every message unreadable.
func (s *Store) checkBackend() error {
	kind := "local"
	if _, ok := s.blobs.(*s3Blobs); ok {
		kind = "s3"
	}
	recorded := s.Get("storage_backend")
	if recorded == "" {
		recorded = "local"
		if s.countMessages() == 0 {
			recorded = kind
		}
		s.Set("storage_backend", recorded)
	}
	if recorded != kind {
		return fmt.Errorf("message files are recorded as stored in %q storage but domailm was started with %q storage; "+
			"run `domailm storage migrate --to %s` first (see README, \"Storage\")", recorded, kind, kind)
	}
	return nil
}

func (s *Store) countMessages() int {
	var n int
	s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM messages) + (SELECT COUNT(*) FROM outbound WHERE status='queued')`).Scan(&n)
	return n
}

func (s *Store) Close() error { return s.db.Close() }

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
	Lang             string // preferred UI language; empty follows the browser
}

const userCols = `id, username, display_name, default_address, password_hash, is_admin, oidc_sub, oidc_match, rewrite_reply_from, lang`

type scanner interface{ Scan(...any) error }

func scanUser(r scanner) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.DefaultAddress, &u.PasswordHash, &u.IsAdmin, &u.OIDCSub, &u.OIDCMatch, &u.RewriteReplyFrom, &u.Lang)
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

// SetUserLang saves a user's UI language: a catalog's tag, or "" to follow the browser.
func (s *Store) SetUserLang(id int64, lang string) error {
	if lang != "" && locales[lang] == nil {
		return fmt.Errorf("unknown language %q", lang)
	}
	_, err := s.db.Exec(`UPDATE users SET lang=? WHERE id=?`, lang, id)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE owner_id=?`, id).Scan(&n)
	if n > 0 {
		return errMsg("err.user_owns_domain")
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

// blobRef must be held from storing a blob until the rows that reference it are
// committed; see gcMu.
func (s *Store) blobRef() func() {
	s.gcMu.RLock()
	return s.gcMu.RUnlock
}

// StoreSpool makes the spooled content durable as a blob and returns its id.
func (s *Store) StoreSpool(sp *Spool) (string, error) {
	ctx := context.Background()
	id := sp.sum
	if ok, err := s.blobs.Exists(ctx, id); err != nil {
		return "", err
	} else if ok {
		s.db.Exec(`DELETE FROM blob_gc WHERE id=?`, id)
		return id, nil
	}
	if lb, ok := s.blobs.(*localBlobs); ok {
		if err := sp.f.Sync(); err != nil {
			return "", err
		}
		if linked, err := lb.link(id, sp.f.Name()); err != nil || linked {
			return id, err
		}
	}
	return id, s.blobs.Put(ctx, id, sp.Reader(), sp.size)
}

// PutBlob stores a small message built in memory.
func (s *Store) PutBlob(data []byte) (string, error) {
	sp, err := s.SpoolBytes(data)
	if err != nil {
		return "", err
	}
	defer sp.Close()
	return s.StoreSpool(sp)
}

func (s *Store) OpenBlob(id string) (io.ReadCloser, error) {
	return s.blobs.Open(context.Background(), id)
}

func (s *Store) GetBlob(id string) ([]byte, error) {
	rc, err := s.OpenBlob(id)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// OpenMessage returns the full message as a client sees it: the trace headers added
// for this recipient followed by the stored blob.
func (s *Store) OpenMessage(m *Message) (io.ReadCloser, error) {
	rc, err := s.OpenBlob(m.BlobID)
	if err != nil {
		return nil, err
	}
	if m.HdrPrefix == "" {
		return rc, nil
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(strings.NewReader(m.HdrPrefix), rc), rc}, nil
}

// ReadMessage loads a whole message into memory; sizes are bounded by the SMTP limit.
func (s *Store) ReadMessage(m *Message) ([]byte, error) {
	rc, err := s.OpenMessage(m)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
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

// gcBlobs marks blobs as possibly unreferenced. The sweeper deletes them later, after
// checking again, so deleting mail never races with a delivery of identical content.
func (s *Store) gcBlobs(ids []string) {
	for _, id := range ids {
		s.db.Exec(`INSERT INTO blob_gc(id, since) VALUES(?,?) ON CONFLICT(id) DO NOTHING`, id, now())
	}
}

const blobGrace = 10 * 60 // seconds a candidate waits before it is deleted

// SweepBlobs deletes candidate blobs that are still unreferenced after the grace period.
func (s *Store) SweepBlobs(ctx context.Context) (int, error) {
	ids, err := s.blobsOf(`SELECT id FROM blob_gc WHERE since<=? LIMIT 1000`, now()-blobGrace)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	s.gcMu.Lock()
	defer s.gcMu.Unlock()
	removed := 0
	for _, id := range ids {
		var n int
		if err := s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM messages WHERE blob_id=?) + (SELECT COUNT(*) FROM outbound WHERE blob_id=? AND status='queued')`, id, id).Scan(&n); err != nil {
			return removed, err
		}
		if n == 0 {
			if err := s.blobs.Delete(ctx, id); err != nil {
				return removed, err
			}
			removed++
		}
		s.db.Exec(`DELETE FROM blob_gc WHERE id=?`, id)
	}
	return removed, nil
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
