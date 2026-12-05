package main

import (
	"errors"
	"strings"
)

// Queries used only by the IMAP server.

// imapViewMsg is one message of a selected mailbox as an IMAP client knows it.
type imapViewMsg struct {
	uid    uint32
	modSeq uint64 // mod-sequence of the flags the client was last told about
	gone   bool   // expunged, but the client has not been told yet
}

// imapView lists a mailbox for a new selection, in UID order (index+1 is the
// sequence number), with the sequence number of the first unseen message.
func (s *Store) imapView(mailboxID int64) (view []imapViewMsg, firstUnseen uint32, err error) {
	rows, err := s.db.Query(`SELECT uid, modseq, instr(' '||lower(flags)||' ', ' \seen ')>0
		FROM messages WHERE mailbox_id=? ORDER BY uid`, mailboxID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var v imapViewMsg
		var seen bool
		if err := rows.Scan(&v.uid, &v.modSeq, &seen); err != nil {
			return nil, 0, err
		}
		view = append(view, v)
		if !seen && firstUnseen == 0 {
			firstUnseen = uint32(len(view))
		}
	}
	return view, firstUnseen, rows.Err()
}

// imapUIDs lists the UIDs of a mailbox in order.
func (s *Store) imapUIDs(mailboxID int64) ([]uint32, error) {
	rows, err := s.db.Query(`SELECT uid FROM messages WHERE mailbox_id=? ORDER BY uid`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var u uint32
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// imapMsg is a message row, with the cached header block when it was asked for.
type imapMsg struct {
	*Message
	header []byte // nil when not cached (or not loaded)
}

// imapMessages loads the messages of a mailbox with the given UIDs, keyed by UID.
// UIDs that no longer exist are absent from the result.
func (s *Store) imapMessages(mailboxID int64, uids []uint32, withHeader bool) (map[uint32]*imapMsg, error) {
	out := make(map[uint32]*imapMsg, len(uids))
	for len(uids) > 0 {
		chunk := uids
		if len(chunk) > 500 {
			chunk = chunk[:500]
		}
		uids = uids[len(chunk):]
		cols := messageCols
		if withHeader {
			cols += ", header"
		}
		args := make([]any, 0, len(chunk)+1)
		args = append(args, mailboxID)
		for _, u := range chunk {
			args = append(args, u)
		}
		rows, err := s.db.Query(`SELECT `+cols+` FROM messages WHERE mailbox_id=? AND uid IN (?`+
			strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			m := &imapMsg{}
			var extra []any
			if withHeader {
				extra = append(extra, &m.header)
			}
			if m.Message, err = scanMessage(rows, extra...); err != nil {
				rows.Close()
				return nil, err
			}
			out[m.UID] = m
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// imapDeleted lists the messages of a mailbox flagged \Deleted, in UID order.
func (s *Store) imapDeleted(mailboxID int64) ([]*Message, error) {
	return s.queryMessages(`SELECT `+messageCols+` FROM messages
		WHERE mailbox_id=? AND instr(' '||lower(flags)||' ', ' \deleted ')>0 ORDER BY uid`, mailboxID)
}

func (s *Store) imapCountDeleted(mailboxID int64) uint32 {
	var n uint32
	s.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE mailbox_id=? AND instr(' '||lower(flags)||' ', ' \deleted ')>0`, mailboxID).Scan(&n)
	return n
}

// imapCopy copies messages into dest in one transaction and returns their new UIDs,
// in the order of msgs. With move set, the originals are expunged in the same
// transaction (leaving QRESYNC tombstones), so that a MOVE is all or nothing.
//
// It does what CopyMessage and DeleteMessages do, batched: IMAP clients copy and move
// hundreds of messages at a time, and one transaction per message would mean one disk
// flush per message.
func (s *Store) imapCopy(msgs []*Message, dest *Mailbox, move bool) ([]uint32, error) {
	if len(msgs) == 0 {
		return nil, nil
	}
	unlock := s.blobRef()
	defer unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	uids := make([]uint32, len(msgs))
	for i, m := range msgs {
		var modseq uint64
		if err := tx.QueryRow(`UPDATE mailboxes SET uidnext=uidnext+1, highest_modseq=highest_modseq+1 WHERE id=?
			RETURNING uidnext-1, highest_modseq`, dest.ID).Scan(&uids[i], &modseq); err != nil {
			return nil, err
		}
		res, err := tx.Exec(`INSERT INTO messages(mailbox_id, uid, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name,
			subject, message_id, category, ai_reason, auth, spam, modseq, sent_date, to_addrs, hdr_prefix, header, indexed)
			SELECT ?, ?, flags, internal_date, size, blob_id, rcpt_to, mail_from, from_addr, from_name,
			subject, message_id, category, ai_reason, auth, spam, ?, sent_date, to_addrs, hdr_prefix, header, indexed FROM messages WHERE id=?`,
			dest.ID, uids[i], modseq, m.ID)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil, errIMAPGone
		}
		id, _ := res.LastInsertId()
		if _, err := tx.Exec(`INSERT INTO message_text(id, hdrs, body) SELECT ?, hdrs, body FROM message_text WHERE id=?`, id, m.ID); err != nil {
			return nil, err
		}
		if !move {
			continue
		}
		if err := tx.QueryRow(`UPDATE mailboxes SET highest_modseq=highest_modseq+1 WHERE id=? RETURNING highest_modseq`, m.MailboxID).Scan(&modseq); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO expunged(mailbox_id, uid, modseq, expunged_at) VALUES(?,?,?,?)
			ON CONFLICT(mailbox_id, uid) DO UPDATE SET modseq=excluded.modseq`, m.MailboxID, m.UID, modseq, now()); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`DELETE FROM messages WHERE id=?`, m.ID); err != nil {
			return nil, err
		}
	}
	return uids, tx.Commit()
}

// errIMAPGone means a message was expunged while a command was working on it.
var errIMAPGone = errors.New("message was expunged meanwhile")

// imapSearchRow is a message matched by SEARCH.
type imapSearchRow struct {
	uid    uint32
	modSeq uint64
}

// imapSearch runs an IMAP SEARCH condition (built by imapSearchSQL, on messages
// aliased m) over the messages of a mailbox with a UID up to maxUID.
func (s *Store) imapSearch(mailboxID int64, maxUID uint32, cond string, args []any) ([]imapSearchRow, error) {
	rows, err := s.db.Query(`SELECT m.uid, m.modseq FROM messages m WHERE m.mailbox_id=? AND m.uid<=? AND (`+cond+`) ORDER BY m.uid`,
		append([]any{mailboxID, maxUID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []imapSearchRow
	for rows.Next() {
		var r imapSearchRow
		if err := rows.Scan(&r.uid, &r.modSeq); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
