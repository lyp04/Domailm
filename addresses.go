package main

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// The address book answers two questions for a user who hands a different address to
// every company: which addresses are in use, and has anyone other than the company an
// address was given to started writing to it (a sign the address leaked or was sold).
//
// Every delivery records the sender's organisational domain against the address it was
// sent to. The first sender seen for an address becomes its expected sender; any later
// sender is unexpected until the user says otherwise. The record is kept separately from
// the messages, so deleting the mail does not erase the evidence.

const (
	senderNew      = 0 // not the party this address was given to, not yet reviewed
	senderExpected = 1
	senderLeak     = 2 // reviewed and confirmed as a leak
)

type AddressSender struct {
	Domain     string
	State      int
	Count      int
	Unverified int // messages that failed sender authentication
	First      time.Time
	Last       time.Time
}

type AddressInfo struct {
	Address string
	Open    bool // meant to be public: any sender is fine
	Senders []*AddressSender
	Count   int
	Last    time.Time
}

func (i *AddressInfo) byState(state int) (out []*AddressSender) {
	for _, s := range i.Senders {
		if s.State == state {
			out = append(out, s)
		}
	}
	return
}

func (i *AddressInfo) Expected() []*AddressSender { return i.byState(senderExpected) }
func (i *AddressInfo) Leaks() []*AddressSender    { return i.byState(senderLeak) }

// Unexpected lists senders that still need the user's attention.
func (i *AddressInfo) Unexpected() []*AddressSender {
	if i.Open {
		return nil
	}
	return i.byState(senderNew)
}

// Status summarises the address for the list: alert | leak | open | ok.
func (i *AddressInfo) Status() string {
	switch {
	case i.Open:
		return "open"
	case len(i.Unexpected()) > 0:
		return "alert"
	case len(i.Leaks()) > 0:
		return "leak"
	}
	return "ok"
}

func (i *AddressInfo) sender(domain string) *AddressSender {
	for _, s := range i.Senders {
		if strings.EqualFold(s.Domain, domain) {
			return s
		}
	}
	return nil
}

// senderDomain is the organisational domain a message claims to come from.
func senderDomain(fromAddr, mailFrom string) string {
	for _, addr := range []string{fromAddr, mailFrom} {
		if _, host, ok := splitAddr(addr); ok {
			return orgDomain(strings.ToLower(host))
		}
	}
	return "unknown"
}

// verifiedAuth reports whether a stored authentication summary shows that the From
// domain was authenticated (SPF or DKIM aligned with it).
func verifiedAuth(auth string) bool {
	return strings.Contains(auth, "align=pass") || strings.Contains(auth, "dmarc=pass")
}

// external reports whether a message arrived from outside, i.e. is subject to sender checks.
func (m *Message) external() bool { return m.RcptTo != "" && m.Auth != "" && m.Auth != "local" }

// ---------- store ----------

// RecordAddressSender notes that address received a message from domain. The first
// sender ever seen for an address is taken to be the party it was given to.
func (s *Store) RecordAddressSender(userID int64, address, domain string, verified bool, t time.Time) error {
	_, err := s.db.Exec(`INSERT INTO address_senders(user_id, address, domain, state, count, unverified, first_seen, last_seen)
		VALUES(?1, ?2, ?3, CASE WHEN EXISTS(SELECT 1 FROM address_senders WHERE user_id=?1 AND address=?2) THEN 0 ELSE 1 END, 1, ?4, ?5, ?5)
		ON CONFLICT(user_id, address, domain) DO UPDATE SET count=count+1, unverified=unverified+excluded.unverified,
			first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen)`,
		userID, strings.ToLower(address), strings.ToLower(domain), b2i(!verified), t.Unix())
	return err
}

// backfillAddressSenders builds the record from mail delivered before the feature existed.
func (s *Store) backfillAddressSenders() error {
	if s.Get("address_backfill") == "1" {
		return nil
	}
	rows, err := s.db.Query(`SELECT b.user_id, m.rcpt_to, m.from_addr, m.mail_from, m.auth, m.internal_date
		FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id
		WHERE m.rcpt_to<>'' AND m.auth NOT IN ('', 'local') ORDER BY m.internal_date, m.id`)
	if err != nil {
		return err
	}
	type rec struct {
		user              int64
		rcpt, from, mfrom string
		auth              string
		date              int64
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.user, &r.rcpt, &r.from, &r.mfrom, &r.auth, &r.date); err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	rows.Close()
	for _, r := range recs {
		if err := s.RecordAddressSender(r.user, r.rcpt, senderDomain(r.from, r.mfrom), verifiedAuth(r.auth), time.Unix(r.date, 0)); err != nil {
			return err
		}
	}
	return s.Set("address_backfill", "1")
}

// AddressBook lists every address of the user that has received outside mail.
func (s *Store) AddressBook(u *User) ([]*AddressInfo, error) {
	open := map[string]bool{}
	prefs, err := s.db.Query(`SELECT address, open FROM address_prefs WHERE user_id=?`, u.ID)
	if err != nil {
		return nil, err
	}
	for prefs.Next() {
		var addr string
		var o bool
		if err := prefs.Scan(&addr, &o); err != nil {
			prefs.Close()
			return nil, err
		}
		open[addr] = o
	}
	prefs.Close()

	rows, err := s.db.Query(`SELECT address, domain, state, count, unverified, first_seen, last_seen
		FROM address_senders WHERE user_id=? ORDER BY address, state=1 DESC, first_seen`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AddressInfo
	var cur *AddressInfo
	for rows.Next() {
		var addr string
		var first, last int64
		sd := &AddressSender{}
		if err := rows.Scan(&addr, &sd.Domain, &sd.State, &sd.Count, &sd.Unverified, &first, &last); err != nil {
			return nil, err
		}
		sd.First, sd.Last = time.Unix(first, 0), time.Unix(last, 0)
		if cur == nil || cur.Address != addr {
			// The account's main address is public by nature unless the user says otherwise.
			o, set := open[addr]
			if !set {
				o = strings.EqualFold(addr, u.DefaultAddress)
			}
			cur = &AddressInfo{Address: addr, Open: o}
			out = append(out, cur)
		}
		cur.Senders = append(cur.Senders, sd)
		cur.Count += sd.Count
		if sd.Last.After(cur.Last) {
			cur.Last = sd.Last
		}
	}
	return out, rows.Err()
}

func (s *Store) AddressInfo(u *User, address string) (*AddressInfo, error) {
	list, err := s.AddressBook(u)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		if strings.EqualFold(i.Address, address) {
			return i, nil
		}
	}
	return nil, nil
}

func (s *Store) SetSenderState(userID int64, address, domain string, state int) error {
	_, err := s.db.Exec(`UPDATE address_senders SET state=? WHERE user_id=? AND address=? AND domain=?`, state, userID, address, domain)
	return err
}

func (s *Store) SetAddressOpen(userID int64, address string, open bool) error {
	_, err := s.db.Exec(`INSERT INTO address_prefs(user_id, address, open) VALUES(?,?,?)
		ON CONFLICT(user_id, address) DO UPDATE SET open=excluded.open`, userID, strings.ToLower(address), b2i(open))
	return err
}

// AddressMessage is a received message together with the folder it is in.
type AddressMessage struct {
	*Message
	Box string
}

// AddressMessages lists the mail still stored that was delivered to one address, newest first.
func (s *Store) AddressMessages(userID int64, address string, limit int) ([]*AddressMessage, error) {
	rows, err := s.db.Query(`SELECT m.id, m.mailbox_id, m.uid, m.flags, m.internal_date, m.size, m.blob_id, m.rcpt_to, m.mail_from, m.from_addr, m.from_name, m.subject, m.message_id, m.category, m.ai_reason, m.auth, b.name
		FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id
		WHERE b.user_id=? AND m.rcpt_to=? ORDER BY m.internal_date DESC, m.id DESC LIMIT ?`, userID, address, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AddressMessage
	for rows.Next() {
		m := &Message{}
		var flags, box string
		var date int64
		if err := rows.Scan(&m.ID, &m.MailboxID, &m.UID, &flags, &date, &m.Size, &m.BlobID, &m.RcptTo, &m.MailFrom, &m.FromAddr, &m.FromName, &m.Subject, &m.MessageID, &m.Category, &m.AIReason, &m.Auth, &box); err != nil {
			return nil, err
		}
		m.Flags, m.Date = strings.Fields(flags), time.Unix(date, 0)
		out = append(out, &AddressMessage{m, box})
	}
	return out, rows.Err()
}

// ---------- per-message verdict ----------

// SenderCheck says how a message's sender relates to the address it was sent to.
type SenderCheck struct {
	Status   string // "" (not applicable or fine) | new | leak | unverified
	Domain   string
	Expected []*AddressSender
}

// ExpectedDomains lists the domains of the expected senders.
func (c SenderCheck) ExpectedDomains() []string {
	out := make([]string, len(c.Expected))
	for i, s := range c.Expected {
		out[i] = s.Domain
	}
	return out
}

// Label is the message ID of the status's short label.
func (c SenderCheck) Label() string {
	switch c.Status {
	case "new":
		return "check.new"
	case "leak":
		return "check.leak"
	case "unverified":
		return "check.unverified"
	}
	return ""
}

func checkSender(info *AddressInfo, m *Message) SenderCheck {
	if info == nil || info.Open || !m.external() {
		return SenderCheck{}
	}
	c := SenderCheck{Domain: senderDomain(m.FromAddr, m.MailFrom), Expected: info.Expected()}
	sd := info.sender(c.Domain)
	switch {
	case sd == nil || sd.State == senderNew:
		c.Status = "new"
	case sd.State == senderLeak:
		c.Status = "leak"
	case !verifiedAuth(m.Auth):
		// Claims to be the expected sender but could not prove it.
		c.Status = "unverified"
	}
	return c
}

// addressIndex maps each of the user's addresses to its record, for checking many messages.
func (a *App) addressIndex(u *User) map[string]*AddressInfo {
	list, _ := a.store.AddressBook(u)
	idx := make(map[string]*AddressInfo, len(list))
	for _, i := range list {
		idx[strings.ToLower(i.Address)] = i
	}
	return idx
}

func alertCount(list []*AddressInfo) (n int) {
	for _, i := range list {
		if i.Status() == "alert" {
			n++
		}
	}
	return
}

// ---------- web ----------

func (a *App) handleAddresses(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	all, err := a.store.AddressBook(c.User)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.FormValue("q")))
	only := r.FormValue("show")
	var list []*AddressInfo
	for _, i := range all {
		match := q == "" || strings.Contains(i.Address, q)
		for _, s := range i.Senders {
			match = match || strings.Contains(s.Domain, q)
		}
		if match && (only != "alert" || i.Status() == "alert" || i.Status() == "leak") {
			list = append(list, i)
		}
	}
	rank := map[string]int{"alert": 0, "leak": 1, "ok": 2, "open": 2}
	sort.SliceStable(list, func(x, y int) bool {
		if rx, ry := rank[list[x].Status()], rank[list[y].Status()]; rx != ry {
			return rx < ry
		}
		return list[x].Last.After(list[y].Last)
	})
	leaks := 0
	for _, i := range all {
		if i.Status() == "leak" {
			leaks++
		}
	}
	a.render(w, r, c, "addresses", &pageData{Title: c.T("nav.addresses"), Nav: "addresses", D: map[string]any{
		"List": list, "Total": len(all), "Alerts": alertCount(all), "Leaks": leaks, "Q": r.FormValue("q"), "Only": only == "alert",
	}})
}

func (a *App) handleAddressView(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	info, err := a.store.AddressInfo(c.User, strings.TrimSpace(r.FormValue("addr")))
	if err != nil || info == nil {
		http.NotFound(w, r)
		return
	}
	const limit = 200
	msgs, _ := a.store.AddressMessages(c.User.ID, info.Address, limit)
	type row struct {
		*AddressMessage
		Unread bool
		Check  SenderCheck
	}
	rows := make([]row, len(msgs))
	for i, m := range msgs {
		rows[i] = row{m, !m.HasFlag(`\Seen`), checkSender(info, m.Message)}
	}
	a.render(w, r, c, "address", &pageData{Title: info.Address, Nav: "addresses", D: map[string]any{
		"Info": info, "Rows": rows, "Truncated": len(msgs) == limit,
	}})
}

func (a *App) handleAddressSender(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	addr := r.FormValue("addr")
	state, ok := map[string]int{"new": senderNew, "expected": senderExpected, "leak": senderLeak}[r.FormValue("state")]
	if !ok {
		http.Error(w, "bad state", http.StatusBadRequest)
		return
	}
	msg := c.T(map[int]string{senderNew: "address.marked_new", senderExpected: "address.marked_expected", senderLeak: "address.marked_leak"}[state])
	a.result(w, r, c, "/addresses/view?addr="+urlQueryEscape(addr), a.store.SetSenderState(c.User.ID, addr, r.FormValue("domain"), state), msg)
}

func (a *App) handleAddressOpen(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	addr := r.FormValue("addr")
	info, err := a.store.AddressInfo(c.User, addr)
	if err != nil || info == nil {
		http.NotFound(w, r)
		return
	}
	open := r.FormValue("open") == "1"
	msg := c.T("address.checking_again")
	if open {
		msg = c.T("address.made_open")
	}
	a.result(w, r, c, "/addresses/view?addr="+urlQueryEscape(addr), a.store.SetAddressOpen(c.User.ID, info.Address, open), msg)
}
