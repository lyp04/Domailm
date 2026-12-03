package main

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

type Mailbox struct {
	ID          int64
	UserID      int64
	Name        string
	UIDValidity uint32
	UIDNext     uint32
	Subscribed  bool
}

type Message struct {
	ID        int64
	MailboxID int64
	UID       uint32
	Flags     []string
	Date      time.Time
	Size      int64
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
}

func (m *Message) HasFlag(f string) bool {
	for _, x := range m.Flags {
		if strings.EqualFold(x, f) {
			return true
		}
	}
	return false
}

const mailboxCols = `id, user_id, name, uidvalidity, uidnext, subscribed`

func scanMailbox(r scanner) (*Mailbox, error) {
	m := &Mailbox{}
	err := r.Scan(&m.ID, &m.UserID, &m.Name, &m.UIDValidity, &m.UIDNext, &m.Subscribed)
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
	_, err := s.db.Exec(`INSERT OR IGNORE INTO mailboxes(user_id, name, uidvalidity) VALUES(?,?,?)`, userID, name, uint32(time.Now().Unix()))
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

func (s *Store) RenameMailbox(mb *Mailbox, newName string) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET name=? WHERE id=?`, newName, mb.ID)
	return err
}

func (s *Store) SetSubscribed(mb *Mailbox, v bool) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET subscribed=? WHERE id=?`, b2i(v), mb.ID)
	return err
}

type MailboxCounts struct{ Total, Unseen int }

func (s *Store) Counts(mailboxID int64) (c MailboxCounts) {
	s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ' '||flags||' ' LIKE '% \Seen %' THEN 0 ELSE 1 END),0) FROM messages WHERE mailbox_id=?`, mailboxID).Scan(&c.Total, &c.Unseen)
	return
}

const messageCols = `id, mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name, subject, message_id, category, ai_reason, auth`

func scanMessage(r scanner) (*Message, error) {
	m := &Message{}
	var flags string
	var date int64
	err := r.Scan(&m.ID, &m.MailboxID, &m.UID, &flags, &date, &m.Size, &m.BlobID, &m.RcptTo, &m.MailFrom, &m.FromAddr, &m.FromName, &m.Subject, &m.MessageID, &m.Category, &m.AIReason, &m.Auth)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Flags = strings.Fields(flags)
	m.Date = time.Unix(date, 0)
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

// MessageForUser loads a message only if it belongs to one of the user's mailboxes.
func (s *Store) MessageForUser(userID, id int64) (*Message, error) {
	return scanMessage(s.db.QueryRow(`SELECT m.id, m.mailbox_id, m.uid, m.flags, m.internal_date, m.size, m.blob_id, m.rcpt_to, m.mail_from, m.from_addr, m.from_name, m.subject, m.message_id, m.category, m.ai_reason, m.auth
		FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE m.id=? AND b.user_id=?`, id, userID))
}

// DeliveredAddress finds the address a message with this Message-ID reached the user at.
func (s *Store) DeliveredAddress(userID int64, messageID string) string {
	var addr string
	s.db.QueryRow(`SELECT m.rcpt_to FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id
		WHERE b.user_id=? AND m.message_id=? AND m.rcpt_to<>'' ORDER BY m.id LIMIT 1`, userID, messageID).Scan(&addr)
	return addr
}

// AddMessage appends a message to a mailbox, allocating the next UID.
func (s *Store) AddMessage(mb *Mailbox, m *Message) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var uid uint32
	if err := tx.QueryRow(`SELECT uidnext FROM mailboxes WHERE id=?`, mb.ID).Scan(&uid); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE mailboxes SET uidnext=? WHERE id=?`, uid+1, mb.ID); err != nil {
		return err
	}
	if m.Date.IsZero() {
		m.Date = time.Now()
	}
	res, err := tx.Exec(`INSERT INTO messages(mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name, subject, message_id, category, ai_reason, auth)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		mb.ID, uid, strings.Join(m.Flags, " "), m.Date.Unix(), m.Size, m.BlobID, m.RcptTo, m.MailFrom, m.FromAddr, m.FromName, m.Subject, m.MessageID, m.Category, m.AIReason, m.Auth)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	m.ID, _ = res.LastInsertId()
	m.UID = uid
	m.MailboxID = mb.ID
	return nil
}

func (s *Store) SetFlags(id int64, flags []string) error {
	_, err := s.db.Exec(`UPDATE messages SET flags=? WHERE id=?`, strings.Join(flags, " "), id)
	return err
}

// CopyMessage copies a message into another mailbox, sharing the stored blob.
func (s *Store) CopyMessage(m *Message, dest *Mailbox) error {
	c := *m
	c.ID = 0
	return s.AddMessage(dest, &c)
}

func (s *Store) DeleteMessages(msgs []*Message) error {
	var blobs []string
	for _, m := range msgs {
		if _, err := s.db.Exec(`DELETE FROM messages WHERE id=?`, m.ID); err != nil {
			return err
		}
		blobs = append(blobs, m.BlobID)
	}
	s.gcBlobs(blobs)
	return nil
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
	Created     time.Time
}

func (s *Store) Enqueue(from, rcpt, blobID string) error {
	_, err := s.db.Exec(`INSERT INTO outbound(mail_from, rcpt_to, blob_id, next_attempt, created_at) VALUES(?,?,?,?,?)`, from, rcpt, blobID, now(), now())
	return err
}

func (s *Store) outboundQuery(q string, args ...any) ([]*Outbound, error) {
	rows, err := s.db.Query(`SELECT id, mail_from, rcpt_to, blob_id, attempts, next_attempt, status, last_error, created_at FROM outbound `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Outbound
	for rows.Next() {
		o := &Outbound{}
		var next, created int64
		if err := rows.Scan(&o.ID, &o.MailFrom, &o.RcptTo, &o.BlobID, &o.Attempts, &next, &o.Status, &o.LastError, &created); err != nil {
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

func (s *Store) FinishOutbound(o *Outbound, status, lastErr string) {
	s.db.Exec(`UPDATE outbound SET status=?, last_error=?, attempts=attempts+1 WHERE id=?`, status, lastErr, o.ID)
	s.gcBlobs([]string{o.BlobID})
}

func (s *Store) RetryOutbound(o *Outbound, next time.Time, lastErr string) {
	s.db.Exec(`UPDATE outbound SET attempts=attempts+1, next_attempt=?, last_error=? WHERE id=?`, next.Unix(), lastErr, o.ID)
}

func (s *Store) PurgeOutbound() {
	s.db.Exec(`DELETE FROM outbound WHERE status<>'queued' AND created_at<?`, time.Now().Add(-14*24*time.Hour).Unix())
}
