package main

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/lyp04/domailm/internal/imapserver"
)

// SEARCH is translated into one SQL query over the messages table and the search
// index (see textCond); message files are never opened. Text matching is
// case-insensitive for ASCII. Messages the background indexer has not reached yet do
// not match BODY and TEXT.

func (s *imapSession) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, options *imap.SearchOptions) (*imap.SearchData, error) {
	if options.ReturnSave {
		return nil, &imap.Error{Type: imap.StatusResponseTypeBad, Text: "SEARCHRES is not supported"}
	}
	q := imapSearchSQL{s: s}
	cond, err := q.build(criteria)
	if err != nil {
		return nil, err
	}
	rows, err := s.app.store.imapSearch(s.mb.ID, s.maxUID(), cond, q.args)
	if err != nil {
		return nil, err
	}
	var (
		data   imap.SearchData
		seqs   imap.SeqSet
		uids   imap.UIDSet
		modSeq uint64
	)
	for _, r := range rows {
		i := s.index(r.uid)
		if i < 0 || s.view[i].gone {
			continue
		}
		num := uint32(i + 1)
		if kind == imapserver.NumKindUID {
			num = r.uid
			uids.AddNum(imap.UID(r.uid))
		} else {
			seqs.AddNum(num)
		}
		if data.Count == 0 {
			data.Min = num
		}
		data.Max = num
		data.Count++
		modSeq = max(modSeq, r.modSeq)
	}
	if kind == imapserver.NumKindUID {
		data.All = uids
	} else {
		data.All = seqs
	}
	if data.Count > 0 && imapserver.SearchCriteriaHasModSeq(criteria) {
		data.ModSeq = modSeq
	}
	return &data, nil
}

// imapSearchSQL builds the WHERE condition for a SEARCH, on messages aliased m.
// Arguments are appended to args in the order their placeholders appear.
type imapSearchSQL struct {
	s    *imapSession
	args []any
}

func (q *imapSearchSQL) build(c *imap.SearchCriteria) (string, error) {
	var conds []string
	add := func(cond string, args ...any) {
		conds = append(conds, cond)
		q.args = append(q.args, args...)
	}
	// addc takes a condition helper's results (passing them straight to add would
	// make the argument slice a single argument).
	addc := func(cond string, args []any) { add(cond, args...) }
	for _, set := range c.SeqNum {
		addc(uidRangesCond(q.seqRanges(set)))
	}
	for _, set := range c.UID {
		if imap.IsSearchRes(set) {
			return "", &imap.Error{Type: imap.StatusResponseTypeBad, Text: "SEARCHRES is not supported"}
		}
		addc(uidRangesCond(q.uidRanges(set)))
	}
	// Dates compare whole days, ignoring time and time zone (RFC 3501 6.4.4); days
	// are taken in the server's zone.
	if !c.Since.IsZero() {
		add(`m.internal_date >= ?`, dayStart(c.Since))
	}
	if !c.Before.IsZero() {
		add(`m.internal_date < ?`, dayStart(c.Before))
	}
	const sentDate = `(CASE WHEN m.sent_date>0 THEN m.sent_date ELSE m.internal_date END)`
	if !c.SentSince.IsZero() {
		add(sentDate+` >= ?`, dayStart(c.SentSince))
	}
	if !c.SentBefore.IsZero() {
		add(sentDate+` < ?`, dayStart(c.SentBefore))
	}
	for _, h := range c.Header {
		addc(headerCond(h.Key, h.Value))
	}
	for _, t := range c.Body {
		addc(textCond("body", t))
	}
	for _, t := range c.Text {
		addc(textCond("", t))
	}
	for _, f := range c.Flag {
		addc(flagCond(f))
	}
	for _, f := range c.NotFlag {
		cond, args := flagCond(f)
		add("NOT "+cond, args...)
	}
	if c.Larger > 0 {
		add(`m.size > ?`, c.Larger)
	}
	if c.Smaller > 0 {
		add(`m.size < ?`, c.Smaller)
	}
	if c.ModSeq != nil {
		// There are no per-flag mod-sequences; the message's own one stands in.
		add(`m.modseq >= ?`, c.ModSeq.ModSeq)
	}
	for i := range c.Not {
		sub, err := q.build(&c.Not[i])
		if err != nil {
			return "", err
		}
		add("NOT (" + sub + ")")
	}
	for i := range c.Or {
		a, err := q.build(&c.Or[i][0])
		if err != nil {
			return "", err
		}
		b, err := q.build(&c.Or[i][1])
		if err != nil {
			return "", err
		}
		add("((" + a + ") OR (" + b + "))")
	}
	if len(conds) == 0 {
		return "1", nil
	}
	return strings.Join(conds, " AND "), nil
}

func dayStart(t time.Time) int64 {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local).Unix()
}

// seqRanges turns a sequence set into the UID ranges it covers in the client's view.
func (q *imapSearchSQL) seqRanges(set imap.SeqSet) [][2]uint32 {
	view := q.s.view
	n := uint32(len(view))
	var out [][2]uint32
	for _, r := range set {
		a, b := r.Start, r.Stop
		if a == 0 {
			a = n
		}
		if b == 0 {
			b = n
		}
		if a > b {
			a, b = b, a
		}
		a, b = max(a, 1), min(b, n)
		if a > b {
			continue
		}
		out = append(out, [2]uint32{view[a-1].uid, view[b-1].uid})
	}
	return out
}

func (q *imapSearchSQL) uidRanges(set imap.UIDSet) [][2]uint32 {
	top := q.s.maxUID()
	var out [][2]uint32
	for _, r := range set {
		a, b := uint32(r.Start), uint32(r.Stop)
		if a == 0 {
			a = top
		}
		if b == 0 {
			b = top
		}
		if a > b {
			a, b = b, a
		}
		out = append(out, [2]uint32{a, b})
	}
	return out
}

func uidRangesCond(ranges [][2]uint32) (string, []any) {
	if len(ranges) == 0 {
		return "0", nil
	}
	if len(ranges) > 32 {
		// One parameter however long the set is.
		j, _ := json.Marshal(ranges)
		return `EXISTS (SELECT 1 FROM json_each(?) r WHERE m.uid BETWEEN json_extract(r.value, '$[0]') AND json_extract(r.value, '$[1]'))`,
			[]any{string(j)}
	}
	parts := make([]string, len(ranges))
	args := make([]any, 0, 2*len(ranges))
	for i, r := range ranges {
		parts[i] = `m.uid BETWEEN ? AND ?`
		args = append(args, r[0], r[1])
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// asciiLower lowers ASCII letters only, like SQLite's lower().
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func flagCond(f imap.Flag) (string, []any) {
	if strings.EqualFold(string(f), `\Recent`) {
		return "0", nil // no message is ever \Recent here
	}
	return `instr(' '||lower(m.flags)||' ', ?) > 0`, []any{" " + asciiLower(string(f)) + " "}
}

// rawHeader is the cached header block as text, empty when it is not cached yet.
const rawHeader = `lower(COALESCE(CAST(m.header AS TEXT), ''))`

// headerCond matches a header field containing value. The common fields use the
// decoded columns; others look in the raw header block.
func headerCond(key, value string) (string, []any) {
	v := asciiLower(value)
	switch strings.ToLower(key) {
	case "subject":
		return `instr(lower(m.subject), ?) > 0`, []any{v}
	case "from":
		return `instr(lower(m.from_name||' <'||m.from_addr||'>'), ?) > 0`, []any{v}
	case "to", "cc":
		// to_addrs holds To and Cc together.
		return `instr(lower(m.to_addrs), ?) > 0`, []any{v}
	case "message-id":
		return `instr(lower('<'||m.message_id||'>'), ?) > 0`, []any{v}
	}
	field := `instr(char(10)||` + rawHeader + `, ?) > 0`
	fieldArg := "\n" + asciiLower(strings.TrimSpace(key)) + ":"
	if value == "" {
		return field, []any{fieldArg}
	}
	if strings.EqualFold(key, "bcc") || strings.EqualFold(key, "reply-to") {
		// Decoded in the search index, which helps with encoded names.
		c, args := textCond("hdrs", value)
		return "(" + field + " AND " + c + ")", append([]any{fieldArg}, args...)
	}
	return "(" + field + " AND instr(" + rawHeader + ", ?) > 0)", []any{fieldArg, v}
}
