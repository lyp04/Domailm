package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"strings"
	"time"
	"unicode/utf8"
)

// Search runs entirely in SQLite. At delivery the decoded headers and the readable text
// of each message go into message_text, which an FTS5 trigram index covers; that index
// answers substring queries in any script (CJK included) without opening message files.

// textCond returns an SQL condition, on a messages row aliased m, that is true when
// column (hdrs, body or both) contains term, case-insensitively.
func textCond(column, term string) (string, []any) {
	term = strings.TrimSpace(term)
	if term == "" {
		return "1", nil
	}
	if utf8.RuneCountInString(term) >= 3 {
		// A quoted FTS5 string is a phrase; with the trigram tokenizer that is an exact
		// substring match.
		q := `"` + strings.ReplaceAll(term, `"`, `""`) + `"`
		if column == "hdrs" || column == "body" {
			q = column + " : " + q
		}
		return `m.id IN (SELECT rowid FROM message_fts WHERE message_fts MATCH ?)`, []any{q}
	}
	// Too short for a trigram: scan the text table (still no message files).
	lc := strings.ToLower(term)
	switch column {
	case "hdrs", "body":
		return `m.id IN (SELECT id FROM message_text WHERE instr(lower(` + column + `), ?) > 0)`, []any{lc}
	}
	return `m.id IN (SELECT id FROM message_text WHERE instr(lower(hdrs), ?) > 0 OR instr(lower(body), ?) > 0)`, []any{lc, lc}
}

// SearchMailbox finds messages in a mailbox whose headers or text contain every word of
// q, newest first.
func (s *Store) SearchMailbox(mailboxID int64, q string, limit int) ([]*Message, error) {
	where := []string{"m.mailbox_id=?"}
	args := []any{mailboxID}
	for _, w := range splitQuery(q) {
		c, a := textCond("", w)
		where = append(where, c)
		args = append(args, a...)
	}
	args = append(args, limit)
	return s.queryMessages(`SELECT `+prefixed("m")+` FROM messages m WHERE `+strings.Join(where, " AND ")+
		` ORDER BY m.uid DESC LIMIT ?`, args...)
}

// splitQuery splits on spaces but keeps "quoted phrases" together.
func splitQuery(q string) []string {
	var out []string
	for q = strings.TrimSpace(q); q != ""; q = strings.TrimSpace(q) {
		if q[0] == '"' {
			if end := strings.IndexByte(q[1:], '"'); end >= 0 {
				if p := strings.TrimSpace(q[1 : end+1]); p != "" {
					out = append(out, p)
				}
				q = q[end+2:]
				continue
			}
			q = q[1:]
			continue
		}
		f := strings.Fields(q)[0]
		out = append(out, f)
		q = q[len(f):]
	}
	return out
}

// ---------- background indexer ----------

// indexer fills in the search text and cached header of messages that do not have them:
// mail stored before this feature existed, and IMAP APPENDs too large to index inline.
func (a *App) indexer(ctx context.Context) {
	total := 0
	for {
		n, err := a.store.IndexPending(ctx, 50)
		total += n
		if err != nil && ctx.Err() == nil {
			log.Printf("indexer: %v", err)
		}
		if n == 0 || err != nil {
			if total > 0 {
				log.Printf("indexed %d messages for search", total)
				total = 0
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
			continue
		}
		// Leave room for deliveries between batches.
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// IndexPending indexes up to n messages and returns how many it did.
func (s *Store) IndexPending(ctx context.Context, n int) (int, error) {
	msgs, err := s.queryMessages(`SELECT `+messageCols+` FROM messages WHERE indexed=0 LIMIT ?`, n)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, m := range msgs {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		if err := s.indexMessage(m); err != nil {
			log.Printf("indexing message %d: %v", m.ID, err)
			// Mark it anyway so that one unreadable file does not stall the queue.
			s.db.Exec(`UPDATE messages SET indexed=1 WHERE id=?`, m.ID)
		}
		done++
	}
	return done, nil
}

func (s *Store) indexMessage(m *Message) error {
	rc, err := s.OpenMessage(m)
	if err != nil {
		return err
	}
	defer rc.Close()
	h, hdr, br, err := readHeaderFrom(rc)
	if err != nil {
		return err
	}
	meta := headerMeta(h)
	c := parseContent(io.MultiReader(bytes.NewReader(hdr), br))
	idx := indexFromContent(h, c)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var sent any
	if !meta.SentDate.IsZero() {
		sent = meta.SentDate.Unix()
	}
	if _, err := tx.Exec(`UPDATE messages SET header=?, indexed=1,
		sent_date=CASE WHEN sent_date=0 THEN COALESCE(?, 0) ELSE sent_date END,
		to_addrs=CASE WHEN to_addrs='' THEN ? ELSE to_addrs END WHERE id=?`, hdr, sent, meta.ToAddrs, m.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO message_text(id, hdrs, body) VALUES(?,?,?)
		ON CONFLICT(id) DO UPDATE SET hdrs=excluded.hdrs, body=excluded.body`, m.ID, idx.Hdrs, idx.Body); err != nil {
		return err
	}
	return tx.Commit()
}

// PendingIndex is how many messages still wait for the indexer.
func (s *Store) PendingIndex() int {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE indexed=0`).Scan(&n)
	return n
}
