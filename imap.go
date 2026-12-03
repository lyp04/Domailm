package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	"github.com/emersion/go-imap/backend/backendutil"
	"github.com/emersion/go-imap/server"
	"github.com/emersion/go-message"
	"github.com/emersion/go-message/textproto"
)

func (a *App) startIMAP(errc chan<- error) {
	newServer := func(addr string) *server.Server {
		s := server.New(a.imap)
		s.Addr = addr
		s.TLSConfig = a.tls.Config()
		s.AutoLogout = 30 * time.Minute
		s.MaxLiteralSize = maxMessageBytes
		s.ErrorLog = log.New(io.Discard, "", 0)
		s.Enable(specialUseExt{})
		return s
	}
	plain, secure := newServer(a.cfg.IMAPAddr), newServer(a.cfg.IMAPSAddr)
	go func() { errc <- fmt.Errorf("IMAP %s: %w", plain.Addr, plain.ListenAndServe()) }()
	go func() { errc <- fmt.Errorf("IMAPS %s: %w", secure.Addr, secure.ListenAndServeTLS()) }()
}

// specialUseExt advertises SPECIAL-USE so clients map Sent/Junk/Trash to the right folders.
type specialUseExt struct{}

func (specialUseExt) Capabilities(c server.Conn) []string {
	if c.Context().State&imap.AuthenticatedState != 0 {
		return []string{"SPECIAL-USE"}
	}
	return nil
}
func (specialUseExt) Command(string) server.HandlerFactory { return nil }

var specialUse = map[string]string{
	"Sent": imap.SentAttr, "Drafts": imap.DraftsAttr, "Junk": imap.JunkAttr,
	"Trash": imap.TrashAttr, "Archive": imap.ArchiveAttr,
}

type imapBackend struct {
	app     *App
	updates chan backend.Update
}

func newIMAPBackend(app *App) *imapBackend {
	return &imapBackend{app: app, updates: make(chan backend.Update, 256)}
}

func (b *imapBackend) Updates() <-chan backend.Update { return b.updates }

func (b *imapBackend) push(u backend.Update) {
	select {
	case b.updates <- u:
	default: // nobody is draining; clients will resync on their next command
	}
}

func (b *imapBackend) Login(info *imap.ConnInfo, username, password string) (backend.User, error) {
	ip := "unknown"
	if info != nil && info.RemoteAddr != nil {
		ip = strings.TrimSuffix(info.RemoteAddr.String(), ":"+portOf(info.RemoteAddr.String()))
	}
	if !b.app.limiter.Allow(ip) {
		return nil, errors.New("too many failed logins, try again later")
	}
	u, err := b.app.store.AuthAppPassword(username, password)
	if err != nil {
		return nil, err
	}
	if u == nil {
		b.app.limiter.Fail(ip)
		return nil, backend.ErrInvalidCredentials
	}
	return &imapUser{b: b, u: u}, nil
}

func portOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

// notifyNew tells connected clients that a mailbox has a new message.
func (b *imapBackend) notifyNew(userID int64, mb *Mailbox) {
	u, err := b.app.store.UserByID(userID)
	if err != nil || u == nil {
		return
	}
	st := imap.NewMailboxStatus(mb.Name, []imap.StatusItem{imap.StatusMessages})
	st.Messages = uint32(b.app.store.Counts(mb.ID).Total)
	b.push(&backend.MailboxUpdate{Update: backend.NewUpdate(u.Username, mb.Name), MailboxStatus: st})
}

// ---------- user ----------

type imapUser struct {
	b *imapBackend
	u *User
}

func (u *imapUser) Username() string { return u.u.Username }
func (u *imapUser) Logout() error    { return nil }

func (u *imapUser) wrap(mb *Mailbox) *imapMailbox { return &imapMailbox{b: u.b, user: u.u, mb: mb} }

func (u *imapUser) ListMailboxes(subscribed bool) ([]backend.Mailbox, error) {
	mbs, err := u.b.app.store.Mailboxes(u.u.ID)
	if err != nil {
		return nil, err
	}
	var out []backend.Mailbox
	for _, mb := range mbs {
		if subscribed && !mb.Subscribed {
			continue
		}
		out = append(out, u.wrap(mb))
	}
	return out, nil
}

func (u *imapUser) GetMailbox(name string) (backend.Mailbox, error) {
	mb, err := u.b.app.store.MailboxByName(u.u.ID, name)
	if err != nil {
		return nil, err
	}
	if mb == nil {
		return nil, backend.ErrNoSuchMailbox
	}
	return u.wrap(mb), nil
}

func (u *imapUser) CreateMailbox(name string) error {
	name = strings.TrimSuffix(name, "/")
	if name == "" {
		return errors.New("invalid mailbox name")
	}
	if mb, _ := u.b.app.store.MailboxByName(u.u.ID, name); mb != nil {
		return backend.ErrMailboxAlreadyExists
	}
	_, err := u.b.app.store.EnsureMailbox(u.u.ID, name)
	return err
}

func (u *imapUser) DeleteMailbox(name string) error {
	if strings.EqualFold(name, "INBOX") {
		return errors.New("cannot delete INBOX")
	}
	mb, err := u.b.app.store.MailboxByName(u.u.ID, name)
	if err != nil {
		return err
	}
	if mb == nil {
		return backend.ErrNoSuchMailbox
	}
	return u.b.app.store.DeleteMailbox(mb)
}

func (u *imapUser) RenameMailbox(existing, newName string) error {
	if strings.EqualFold(existing, "INBOX") {
		return errors.New("cannot rename INBOX")
	}
	mb, err := u.b.app.store.MailboxByName(u.u.ID, existing)
	if err != nil {
		return err
	}
	if mb == nil {
		return backend.ErrNoSuchMailbox
	}
	if other, _ := u.b.app.store.MailboxByName(u.u.ID, newName); other != nil {
		return backend.ErrMailboxAlreadyExists
	}
	return u.b.app.store.RenameMailbox(mb, newName)
}

// ---------- mailbox ----------

type imapMailbox struct {
	b    *imapBackend
	user *User
	mb   *Mailbox
}

func (m *imapMailbox) Name() string { return m.mb.Name }

func (m *imapMailbox) Info() (*imap.MailboxInfo, error) {
	info := &imap.MailboxInfo{Delimiter: "/", Name: m.mb.Name}
	if attr, ok := specialUse[m.mb.Name]; ok {
		info.Attributes = []string{attr}
	}
	return info, nil
}

func (m *imapMailbox) Status(items []imap.StatusItem) (*imap.MailboxStatus, error) {
	mb, err := m.b.app.store.MailboxByID(m.mb.ID)
	if err != nil || mb == nil {
		return nil, backend.ErrNoSuchMailbox
	}
	m.mb = mb
	msgs, err := m.b.app.store.MessagesByUID(mb.ID)
	if err != nil {
		return nil, err
	}
	st := imap.NewMailboxStatus(mb.Name, items)
	st.Flags = []string{imap.SeenFlag, imap.AnsweredFlag, imap.FlaggedFlag, imap.DeletedFlag, imap.DraftFlag, "$Forwarded", "$Junk", "$NotJunk"}
	st.PermanentFlags = append(append([]string{}, st.Flags...), `\*`)
	for _, item := range items {
		switch item {
		case imap.StatusMessages:
			st.Messages = uint32(len(msgs))
		case imap.StatusUidNext:
			st.UidNext = mb.UIDNext
		case imap.StatusUidValidity:
			st.UidValidity = mb.UIDValidity
		case imap.StatusRecent:
			st.Recent = 0
		case imap.StatusUnseen:
			for _, msg := range msgs {
				if !msg.HasFlag(imap.SeenFlag) {
					st.Unseen++
				}
			}
		}
	}
	for i, msg := range msgs {
		if !msg.HasFlag(imap.SeenFlag) {
			st.UnseenSeqNum = uint32(i + 1)
			break
		}
	}
	return st, nil
}

func (m *imapMailbox) SetSubscribed(v bool) error { return m.b.app.store.SetSubscribed(m.mb, v) }
func (m *imapMailbox) Check() error               { return nil }

// selectMsgs returns the messages matched by a sequence set, with their sequence numbers.
func (m *imapMailbox) selectMsgs(uid bool, seqset *imap.SeqSet) (all []*Message, picked []int, err error) {
	all, err = m.b.app.store.MessagesByUID(m.mb.ID)
	if err != nil {
		return nil, nil, err
	}
	// "*" means the highest number in use.
	if len(all) > 0 {
		max := uint32(len(all))
		if uid {
			max = all[len(all)-1].UID
		}
		for i := range seqset.Set {
			if seqset.Set[i].Start == 0 {
				seqset.Set[i].Start = max
			}
			if seqset.Set[i].Stop == 0 {
				seqset.Set[i].Stop = max
			}
			if seqset.Set[i].Start > seqset.Set[i].Stop {
				seqset.Set[i].Start, seqset.Set[i].Stop = seqset.Set[i].Stop, seqset.Set[i].Start
			}
		}
	}
	for i, msg := range all {
		id := uint32(i + 1)
		if uid {
			id = msg.UID
		}
		if seqset.Contains(id) {
			picked = append(picked, i)
		}
	}
	return all, picked, nil
}

func (m *imapMailbox) fetch(msg *Message, seqNum uint32, items []imap.FetchItem) (*imap.Message, error) {
	out := imap.NewMessage(seqNum, items)
	var raw []byte
	load := func() ([]byte, error) {
		if raw == nil {
			b, err := m.b.app.store.GetBlob(msg.BlobID)
			if err != nil {
				return nil, err
			}
			raw = b
		}
		return raw, nil
	}
	for _, item := range items {
		switch item {
		case imap.FetchEnvelope:
			b, err := load()
			if err != nil {
				return nil, err
			}
			hdr, _ := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(b)))
			out.Envelope, _ = backendutil.FetchEnvelope(hdr)
		case imap.FetchBody, imap.FetchBodyStructure:
			b, err := load()
			if err != nil {
				return nil, err
			}
			br := bufio.NewReader(bytes.NewReader(b))
			hdr, _ := textproto.ReadHeader(br)
			out.BodyStructure, _ = backendutil.FetchBodyStructure(hdr, br, item == imap.FetchBodyStructure)
		case imap.FetchFlags:
			out.Flags = msg.Flags
			if out.Flags == nil {
				out.Flags = []string{}
			}
		case imap.FetchInternalDate:
			out.InternalDate = msg.Date
		case imap.FetchRFC822Size:
			out.Size = uint32(msg.Size)
		case imap.FetchUid:
			out.Uid = msg.UID
		default:
			section, err := imap.ParseBodySectionName(item)
			if err != nil {
				break
			}
			b, err := load()
			if err != nil {
				return nil, err
			}
			br := bufio.NewReader(bytes.NewReader(b))
			hdr, err := textproto.ReadHeader(br)
			if err != nil {
				return nil, err
			}
			l, _ := backendutil.FetchBodySection(hdr, br, section)
			out.Body[section] = l
			if !section.Peek && !msg.HasFlag(imap.SeenFlag) {
				msg.Flags = append(msg.Flags, imap.SeenFlag)
				m.b.app.store.SetFlags(msg.ID, msg.Flags)
			}
		}
	}
	return out, nil
}

func (m *imapMailbox) ListMessages(uid bool, seqset *imap.SeqSet, items []imap.FetchItem, ch chan<- *imap.Message) error {
	defer close(ch)
	all, picked, err := m.selectMsgs(uid, seqset)
	if err != nil {
		return err
	}
	for _, i := range picked {
		fm, err := m.fetch(all[i], uint32(i+1), items)
		if err != nil {
			continue
		}
		ch <- fm
	}
	return nil
}

func (m *imapMailbox) SearchMessages(uid bool, criteria *imap.SearchCriteria) ([]uint32, error) {
	all, err := m.b.app.store.MessagesByUID(m.mb.ID)
	if err != nil {
		return nil, err
	}
	var ids []uint32
	for i, msg := range all {
		seq := uint32(i + 1)
		raw, err := m.b.app.store.GetBlob(msg.BlobID)
		if err != nil {
			continue
		}
		e, _ := message.Read(bytes.NewReader(raw))
		if e == nil {
			continue
		}
		ok, err := backendutil.Match(e, seq, msg.UID, msg.Date, msg.Flags, criteria)
		if err != nil || !ok {
			continue
		}
		if uid {
			ids = append(ids, msg.UID)
		} else {
			ids = append(ids, seq)
		}
	}
	return ids, nil
}

func (m *imapMailbox) CreateMessage(flags []string, date time.Time, body imap.Literal) error {
	raw, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if date.IsZero() {
		date = time.Now()
	}
	blob, err := m.b.app.store.PutBlob(raw)
	if err != nil {
		return err
	}
	h, _ := readHeader(raw)
	name, addr := parseOneAddr(decodeHeader(h.Get("From")))
	msg := &Message{Flags: flags, Date: date, Size: int64(len(raw)), BlobID: blob,
		FromAddr: addr, FromName: name, Subject: decodeHeader(h.Get("Subject")), MessageID: cleanMsgID(h.Get("Message-Id"))}
	if err := m.b.app.store.AddMessage(m.mb, msg); err != nil {
		return err
	}
	m.b.notifyNew(m.user.ID, m.mb)
	return nil
}

func (m *imapMailbox) UpdateMessagesFlags(uid bool, seqset *imap.SeqSet, op imap.FlagsOp, flags []string) error {
	all, picked, err := m.selectMsgs(uid, seqset)
	if err != nil {
		return err
	}
	for _, i := range picked {
		msg := all[i]
		msg.Flags = backendutil.UpdateFlags(msg.Flags, op, flags)
		if err := m.b.app.store.SetFlags(msg.ID, msg.Flags); err != nil {
			return err
		}
		upd := imap.NewMessage(uint32(i+1), []imap.FetchItem{imap.FetchFlags, imap.FetchUid})
		upd.Flags, upd.Uid = msg.Flags, msg.UID
		if upd.Flags == nil {
			upd.Flags = []string{}
		}
		m.b.push(&backend.MessageUpdate{Update: backend.NewUpdate(m.user.Username, m.mb.Name), Message: upd})
	}
	return nil
}

func (m *imapMailbox) CopyMessages(uid bool, seqset *imap.SeqSet, destName string) error {
	dest, err := m.b.app.store.MailboxByName(m.user.ID, destName)
	if err != nil {
		return err
	}
	if dest == nil {
		return backend.ErrNoSuchMailbox
	}
	all, picked, err := m.selectMsgs(uid, seqset)
	if err != nil {
		return err
	}
	for _, i := range picked {
		if err := m.b.app.store.CopyMessage(all[i], dest); err != nil {
			return err
		}
	}
	if len(picked) > 0 {
		m.b.notifyNew(m.user.ID, dest)
	}
	return nil
}

// removeAt deletes the messages at the given indexes and announces each removal,
// highest sequence number first so the numbers stay valid as clients apply them.
func (m *imapMailbox) removeAt(all []*Message, idx []int) error {
	for k := len(idx) - 1; k >= 0; k-- {
		i := idx[k]
		if err := m.b.app.store.DeleteMessages([]*Message{all[i]}); err != nil {
			return err
		}
		m.b.push(&backend.ExpungeUpdate{Update: backend.NewUpdate(m.user.Username, m.mb.Name), SeqNum: uint32(i + 1)})
	}
	return nil
}

func (m *imapMailbox) Expunge() error {
	all, err := m.b.app.store.MessagesByUID(m.mb.ID)
	if err != nil {
		return err
	}
	var idx []int
	for i, msg := range all {
		if msg.HasFlag(imap.DeletedFlag) {
			idx = append(idx, i)
		}
	}
	return m.removeAt(all, idx)
}

// MoveMessages implements the MOVE extension.
func (m *imapMailbox) MoveMessages(uid bool, seqset *imap.SeqSet, destName string) error {
	dest, err := m.b.app.store.MailboxByName(m.user.ID, destName)
	if err != nil {
		return err
	}
	if dest == nil {
		return backend.ErrNoSuchMailbox
	}
	all, picked, err := m.selectMsgs(uid, seqset)
	if err != nil {
		return err
	}
	for _, i := range picked {
		if err := m.b.app.store.CopyMessage(all[i], dest); err != nil {
			return err
		}
	}
	if len(picked) > 0 {
		m.b.notifyNew(m.user.ID, dest)
	}
	return m.removeAt(all, picked)
}
