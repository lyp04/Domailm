package main

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

type Mailbox struct {
	ID            int64
	UserID        int64
	Name          string
	UIDValidity   uint32
	UIDNext       uint32
	Subscribed    bool
	HighestModSeq uint64
	ExpungeFloor  uint64
}

type Message struct {
	ID        int64
	MailboxID int64
	UID       uint32
	Flags     []string
	Date      time.Time // internal date: when it arrived
	Size      int64     // len(HdrPrefix) + blob size
	BlobID    string
	RcptTo    string
	MailFrom  string
	FromAddr  string
	FromName  string
	Subject   string
	MessageID string
	Category  string
	AIReason  string
	Auth      string
	Spam      string // spam score and the rules that fired, for the UI
	ModSeq    uint64
	SentDate  time.Time // the Date header
	ToAddrs   string    // decoded To and Cc, for display and search

	// HdrPrefix holds the trace headers added for this recipient (Return-Path,
	// Delivered-To, Received, Authentication-Results…). The blob itself is the message
	// exactly as received, so one copy serves every recipient.
	HdrPrefix string
}

func (m *Message) HasFlag(f string) bool {
	for _, x := range m.Flags {
		if strings.EqualFold(x, f) {
			return true
		}
	}
	return false
}

// IndexText is what search looks at, extracted once at delivery.
type IndexText struct {
	Hdrs string // decoded From, To, Cc, Subject…
	Body string // text of the readable parts, HTML reduced to text
}

const mailboxCols = `id, user_id, name, uidvalidity, uidnext, subscribed, highest_modseq, expunge_floor`

func scanMailbox(r scanner) (*Mailbox, error) {
	m := &Mailbox{}
	err := r.Scan(&m.ID, &m.UserID, &m.Name, &m.UIDValidity, &m.UIDNext, &m.Subscribed, &m.HighestModSeq, &m.ExpungeFloor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

// canonMailbox makes INBOX case-insensitive, as IMAP requires.
func canonMailbox(name string) string {
	if strings.EqualFold(name, "INBOX") {
		return "INBOX"
	}
	return name
}

func (s *Store) MailboxByName(userID int64, name string) (*Mailbox, error) {
	return scanMailbox(s.db.QueryRow(`SELECT `+mailboxCols+` FROM mailboxes WHERE user_id=? AND name=?`, userID, canonMailbox(name)))
}

func (s *Store) MailboxByID(id int64) (*Mailbox, error) {
	return scanMailbox(s.db.QueryRow(`SELECT `+mailboxCols+` FROM mailboxes WHERE id=?`, id))
}

func (s *Store) Mailboxes(userID int64) ([]*Mailbox, error) {
	rows, err := s.db.Query(`SELECT `+mailboxCols+` FROM mailboxes WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Mailbox
	for rows.Next() {
		m, err := scanMailbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) EnsureMailbox(userID int64, name string) (*Mailbox, error) {
	name = canonMailbox(name)
	if m, err := s.MailboxByName(userID, name); err != nil || m != nil {
		return m, err
	}
	// A recreated mailbox must not reuse a UIDVALIDITY a client may have cached.
	uv := uint32(time.Now().Unix())
	var maxUV uint32
	s.db.QueryRow(`SELECT COALESCE(MAX(uidvalidity),0) FROM mailboxes WHERE user_id=?`, userID).Scan(&maxUV)
	if uv <= maxUV {
		uv = maxUV + 1
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO mailboxes(user_id, name, uidvalidity) VALUES(?,?,?)`, userID, name, uv)
	if err != nil {
		return nil, err
	}
	return s.MailboxByName(userID, name)
}

func (s *Store) DeleteMailbox(mb *Mailbox) error {
	blobs, err := s.blobsOf(`SELECT DISTINCT blob_id FROM messages WHERE mailbox_id=?`, mb.ID)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM mailboxes WHERE id=?`, mb.ID); err != nil {
		return err
	}
	s.gcBlobs(blobs)
	return nil
}

// RenameMailbox renames a mailbox; its UIDs and UIDVALIDITY stay as they are.
func (s *Store) RenameMailbox(mb *Mailbox, newName string) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET name=? WHERE id=?`, canonMailbox(newName), mb.ID)
	return err
}

func (s *Store) SetSubscribed(mb *Mailbox, v bool) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET subscribed=? WHERE id=?`, b2i(v), mb.ID)
	return err
}

type MailboxCounts struct {
	Total, Unseen int
	Size          int64
}

func (s *Store) Counts(mailboxID int64) (c MailboxCounts) {
	s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ' '||flags||' ' LIKE '% \Seen %' THEN 0 ELSE 1 END),0), COALESCE(SUM(size),0)
		FROM messages WHERE mailbox_id=?`, mailboxID).Scan(&c.Total, &c.Unseen, &c.Size)
	return
}

const messageCols = `id, mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name, subject, message_id, category, ai_reason, auth, spam, modseq, sent_date, to_addrs, hdr_prefix`

// prefixed qualifies messageCols with a table alias.
func prefixed(alias string) string {
	cols := strings.Split(messageCols, ", ")
	for i, c := range cols {
		cols[i] = alias + "." + c
	}
	return strings.Join(cols, ", ")
}

func scanMessage(r scanner, extra ...any) (*Message, error) {
	m := &Message{}
	var flags string
	var date, sent int64
	dest := []any{&m.ID, &m.MailboxID, &m.UID, &flags, &date, &m.Size, &m.BlobID, &m.RcptTo, &m.MailFrom, &m.FromAddr, &m.FromName,
		&m.Subject, &m.MessageID, &m.Category, &m.AIReason, &m.Auth, &m.Spam, &m.ModSeq, &sent, &m.ToAddrs, &m.HdrPrefix}
	err := r.Scan(append(dest, extra...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Flags = strings.Fields(flags)
	m.Date = time.Unix(date, 0)
	if sent > 0 {
		m.SentDate = time.Unix(sent, 0)
	}
	return m, nil
}

func (s *Store) queryMessages(q string, args ...any) ([]*Message, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MessagesByUID lists a whole mailbox in UID order; index+1 is the IMAP sequence number.
func (s *Store) MessagesByUID(mailboxID int64) ([]*Message, error) {
	return s.queryMessages(`SELECT `+messageCols+` FROM messages WHERE mailbox_id=? ORDER BY uid`, mailboxID)
}

// MessagesPage lists newest first, for the web mailbox.
func (s *Store) MessagesPage(mailboxID int64, limit, offset int) ([]*Message, error) {
	return s.queryMessages(`SELECT `+messageCols+` FROM messages WHERE mailbox_id=? ORDER BY uid DESC LIMIT ? OFFSET ?`, mailboxID, limit, offset)
}

// Snippets returns the start of each message's text, for list previews.
func (s *Store) Snippets(ids []int64) map[int64]string {
	out := map[int64]string{}
	if len(ids) == 0 {
		return out
	}
	q := `SELECT id, substr(body, 1, 240) FROM message_text WHERE id IN (?` + strings.Repeat(",?", len(ids)-1) + `)`
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var t string
		if rows.Scan(&id, &t) == nil {
			out[id] = strings.Join(strings.Fields(t), " ")
		}
	}
	return out
}

// MessageForUser loads a message only if it belongs to one of the user's mailboxes.
func (s *Store) MessageForUser(userID, id int64) (*Message, error) {
	return scanMessage(s.db.QueryRow(`SELECT `+prefixed("m")+`
		FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE m.id=? AND b.user_id=?`, id, userID))
}

// Header returns the message header block (trace prefix included) from the database
// when it was cached at delivery, or nil.
func (s *Store) Header(id int64) []byte {
	var h []byte
	s.db.QueryRow(`SELECT header FROM messages WHERE id=?`, id).Scan(&h)
	return h
}

// DeliveredAddress finds the address a message with this Message-ID reached the user at.
func (s *Store) DeliveredAddress(userID int64, messageID string) string {
	var addr string
	s.db.QueryRow(`SELECT m.rcpt_to FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id
		WHERE b.user_id=? AND m.message_id=? AND m.rcpt_to<>'' ORDER BY m.id LIMIT 1`, userID, messageID).Scan(&addr)
	return addr
}

// NewMessage carries everything stored for one message.
type NewMessage struct {
	*Message
	Header []byte     // header block including HdrPrefix; nil if unknown
	Text   *IndexText // nil leaves the message for the background indexer
}

// AddMessage appends a message to a mailbox, allocating the next UID and mod-sequence.
func (s *Store) AddMessage(mb *Mailbox, nm NewMessage) error {
	m := nm.Message
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var uid uint32
	var modseq uint64
	if err := tx.QueryRow(`UPDATE mailboxes SET uidnext=uidnext+1, highest_modseq=highest_modseq+1 WHERE id=?
		RETURNING uidnext-1, highest_modseq`, mb.ID).Scan(&uid, &modseq); err != nil {
		return err
	}
	if m.Date.IsZero() {
		m.Date = time.Now()
	}
	var sent int64
	if !m.SentDate.IsZero() {
		sent = m.SentDate.Unix()
	}
	res, err := tx.Exec(`INSERT INTO messages(mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name,
		subject, message_id, category, ai_reason, auth, spam, modseq, sent_date, to_addrs, hdr_prefix, header, indexed)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		mb.ID, uid, strings.Join(m.Flags, " "), m.Date.Unix(), m.Size, m.BlobID, m.RcptTo, m.MailFrom, m.FromAddr, m.FromName,
		m.Subject, m.MessageID, m.Category, m.AIReason, m.Auth, m.Spam, modseq, sent, m.ToAddrs, m.HdrPrefix, nm.Header, b2i(nm.Text != nil))
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	if nm.Text != nil {
		if _, err := tx.Exec(`INSERT INTO message_text(id, hdrs, body) VALUES(?,?,?)`, id, nm.Text.Hdrs, nm.Text.Body); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	m.ID, m.UID, m.ModSeq, m.MailboxID = id, uid, modseq, mb.ID
	return nil
}

// SetFlags replaces a message's flags and gives it a new mod-sequence.
func (s *Store) SetFlags(m *Message, flags []string) error {
	_, err := s.SetFlagsIfUnchanged(m, flags, 0)
	return err
}

// SetFlagsIfUnchanged is SetFlags for STORE (UNCHANGEDSINCE): when unchangedSince is not
// zero and the message was modified after it, nothing changes and false is returned.
func (s *Store) SetFlagsIfUnchanged(m *Message, flags []string, unchangedSince uint64) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cur uint64
	if err := tx.QueryRow(`SELECT modseq FROM messages WHERE id=?`, m.ID).Scan(&cur); err != nil {
		return false, err
	}
	if unchangedSince != 0 && cur > unchangedSince {
		m.ModSeq = cur
		return false, nil
	}
	var modseq uint64
	if err := tx.QueryRow(`UPDATE mailboxes SET highest_modseq=highest_modseq+1 WHERE id=? RETURNING highest_modseq`, m.MailboxID).Scan(&modseq); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE messages SET flags=?, modseq=? WHERE id=?`, strings.Join(flags, " "), modseq, m.ID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	m.Flags, m.ModSeq = flags, modseq
	return true, nil
}

// CopyMessage copies a message into another mailbox, sharing the stored blob.
func (s *Store) CopyMessage(m *Message, dest *Mailbox) (*Message, error) {
	c := *m
	c.ID = 0
	unlock := s.blobRef()
	defer unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var uid uint32
	var modseq uint64
	if err := tx.QueryRow(`UPDATE mailboxes SET uidnext=uidnext+1, highest_modseq=highest_modseq+1 WHERE id=?
		RETURNING uidnext-1, highest_modseq`, dest.ID).Scan(&uid, &modseq); err != nil {
		return nil, err
	}
	res, err := tx.Exec(`INSERT INTO messages(mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name,
		subject, message_id, category, ai_reason, auth, spam, modseq, sent_date, to_addrs, hdr_prefix, header, indexed)
		SELECT ?, ?, ?, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name,
		subject, message_id, category, ai_reason, auth, spam, ?, sent_date, to_addrs, hdr_prefix, header, indexed FROM messages WHERE id=?`,
		dest.ID, uid, strings.Join(m.Flags, " "), modseq, m.ID)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if _, err := tx.Exec(`INSERT INTO message_text(id, hdrs, body) SELECT ?, hdrs, body FROM message_text WHERE id=?`, id, m.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	c.ID, c.UID, c.ModSeq, c.MailboxID = id, uid, modseq, dest.ID
	return &c, nil
}

// DeleteMessages expunges messages, leaving a tombstone per UID for QRESYNC clients.
func (s *Store) DeleteMessages(msgs []*Message) error {
	if len(msgs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var blobs []string
	for _, m := range msgs {
		var modseq uint64
		if err := tx.QueryRow(`UPDATE mailboxes SET highest_modseq=highest_modseq+1 WHERE id=? RETURNING highest_modseq`, m.MailboxID).Scan(&modseq); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO expunged(mailbox_id, uid, modseq, expunged_at) VALUES(?,?,?,?)
			ON CONFLICT(mailbox_id, uid) DO UPDATE SET modseq=excluded.modseq`, m.MailboxID, m.UID, modseq, now()); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM messages WHERE id=?`, m.ID); err != nil {
			return err
		}
		blobs = append(blobs, m.BlobID)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.gcBlobs(blobs)
	return nil
}

// ChangedSince lists the messages of a mailbox modified after modseq, in UID order.
func (s *Store) ChangedSince(mailboxID int64, modseq uint64) ([]*Message, error) {
	return s.queryMessages(`SELECT `+messageCols+` FROM messages WHERE mailbox_id=? AND modseq>? ORDER BY uid`, mailboxID, modseq)
}

// ExpungedSince lists UIDs expunged after modseq. When the tombstones for that range
// were already pruned, complete is false and the caller must fall back to reporting
// every UID that no longer exists.
func (s *Store) ExpungedSince(mb *Mailbox, modseq uint64) (uids []uint32, complete bool, err error) {
	rows, err := s.db.Query(`SELECT uid FROM expunged WHERE mailbox_id=? AND modseq>? ORDER BY uid`, mb.ID, modseq)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var u uint32
		if err := rows.Scan(&u); err != nil {
			return nil, false, err
		}
		uids = append(uids, u)
	}
	return uids, modseq >= mb.ExpungeFloor, rows.Err()
}

// PruneExpunged forgets tombstones older than the retention period.
func (s *Store) PruneExpunged(olderThan time.Duration) {
	cut := time.Now().Add(-olderThan).Unix()
	s.db.Exec(`UPDATE mailboxes SET expunge_floor=MAX(expunge_floor,
		(SELECT MAX(modseq) FROM expunged e WHERE e.mailbox_id=mailboxes.id AND e.expunged_at<?))
		WHERE id IN (SELECT mailbox_id FROM expunged WHERE expunged_at<?)`, cut, cut)
	s.db.Exec(`DELETE FROM expunged WHERE expunged_at<?`, cut)
}

// ---------- outbound queue ----------

type Outbound struct {
	ID          int64
	MailFrom    string
	RcptTo      string
	BlobID      string
	Attempts    int
	NextAttempt time.Time
	Status      string
	LastError   string
	TLS         string // how the last attempt was protected, e.g. "TLS1.3 verified (MTA-STS)"
	Created     time.Time
}

func (s *Store) Enqueue(from, rcpt, blobID string) error {
	_, err := s.db.Exec(`INSERT INTO outbound(mail_from, rcpt_to, blob_id, next_attempt, created_at) VALUES(?,?,?,?,?)`, from, rcpt, blobID, now(), now())
	return err
}

func (s *Store) outboundQuery(q string, args ...any) ([]*Outbound, error) {
	rows, err := s.db.Query(`SELECT id, mail_from, rcpt_to, blob_id, attempts, next_attempt, status, last_error, tls, created_at FROM outbound `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Outbound
	for rows.Next() {
		o := &Outbound{}
		var next, created int64
		if err := rows.Scan(&o.ID, &o.MailFrom, &o.RcptTo, &o.BlobID, &o.Attempts, &next, &o.Status, &o.LastError, &o.TLS, &created); err != nil {
			return nil, err
		}
		o.NextAttempt, o.Created = time.Unix(next, 0), time.Unix(created, 0)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) DueOutbound() ([]*Outbound, error) {
	return s.outboundQuery(`WHERE status='queued' AND next_attempt<=? ORDER BY id LIMIT 50`, now())
}

func (s *Store) RecentOutbound(limit int) ([]*Outbound, error) {
	return s.outboundQuery(`ORDER BY id DESC LIMIT ?`, limit)
}

func (s *Store) FinishOutbound(o *Outbound, status, lastErr, tls string) {
	s.db.Exec(`UPDATE outbound SET status=?, last_error=?, tls=?, attempts=attempts+1 WHERE id=?`, status, lastErr, tls, o.ID)
	s.gcBlobs([]string{o.BlobID})
}

func (s *Store) RetryOutbound(o *Outbound, next time.Time, lastErr, tls string) {
	s.db.Exec(`UPDATE outbound SET attempts=attempts+1, next_attempt=?, last_error=?, tls=? WHERE id=?`, next.Unix(), lastErr, tls, o.ID)
}

func (s *Store) PurgeOutbound() {
	s.db.Exec(`DELETE FROM outbound WHERE status<>'queued' AND created_at<?`, time.Now().Add(-14*24*time.Hour).Unix())
}
