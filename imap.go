package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/lyp04/domailm/internal/imapserver"
)

// The IMAP server is go-imap v2's server (vendored in internal/imapserver with
// CONDSTORE/QRESYNC added) over the mail store. Each connection keeps its own view of
// the selected mailbox (UIDs in order, so index+1 is the sequence number) and finds out
// what changed from the database: new UIDs, mod-sequences above the last one it saw and
// expunge tombstones. Notify only wakes IDLE sessions early; every command also checks.

// imapServer serves IMAP for an App.
type imapServer struct {
	app *App

	once sync.Once
	srv  *imapserver.Server

	mu       sync.Mutex
	watchers map[int64]map[*imapSession]struct{} // mailbox ID → sessions that selected it
}

func newIMAPServer(a *App) *imapServer {
	return &imapServer{app: a, watchers: map[int64]map[*imapSession]struct{}{}}
}

var imapListenerLimits = listenerLimits{
	perIP:   20,
	global:  1000,
	tooMany: "* BYE Too many connections from your address\r\n",
	banned:  "* BYE Your address is blocked\r\n",
}

func (a *App) startIMAP(errc chan<- error) {
	listen := func(addr string, implicitTLS bool) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errc <- fmt.Errorf("IMAP %s: %w", addr, err)
			return
		}
		ln = a.guard.Listener(ln, imapListenerLimits)
		if implicitTLS {
			ln = tls.NewListener(ln, a.tls.Config())
		}
		errc <- fmt.Errorf("IMAP %s: %w", addr, a.imap.serve(ln))
	}
	go listen(a.cfg.IMAPAddr, false)
	go listen(a.cfg.IMAPSAddr, true)
}

// serve accepts IMAP connections on ln until it is closed. A *tls.Conn listener gives
// implicit TLS; otherwise clients must use STARTTLS before they can log in.
func (s *imapServer) serve(ln net.Listener) error {
	return s.server().Serve(ln)
}

func (s *imapServer) server() *imapserver.Server {
	// Built on first use: the TLS manager does not exist yet when newIMAPServer runs.
	s.once.Do(func() {
		s.srv = imapserver.New(&imapserver.Options{
			NewSession: func(c *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
				return &imapSession{srv: s, app: s.app, conn: c, wake: make(chan struct{}, 1)}, nil, nil
			},
			Caps: imap.CapSet{
				imap.CapIMAP4rev1:    {},
				imap.CapUIDPlus:      {},
				imap.CapMove:         {},
				imap.CapSpecialUse:   {},
				imap.CapCondStore:    {},
				imap.CapQResync:      {},
				imap.CapNamespace:    {},
				imap.CapESearch:      {},
				imap.CapListExtended: {},
				imap.CapListStatus:   {},
				imap.CapChildren:     {},
				imap.CapStatusSize:   {},
			},
			TLSConfig: s.app.tls.Config(),
			Logger:    imapLogger{},
		})
	})
	return s.srv
}

// imapLogger drops the per-connection noise (clients that disconnect, time out or fail
// the TLS handshake) and keeps what points at a bug.
type imapLogger struct{}

func (imapLogger) Printf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if strings.HasPrefix(msg, "failed to read command") || strings.HasPrefix(msg, "failed to write greeting") {
		return
	}
	log.Printf("imap: %s", msg)
}

// Notify tells sessions that have a mailbox selected that it changed: messages were
// added, flagged or removed. Sessions in IDLE report the change at once; the others do
// at their next command.
func (s *imapServer) Notify(mailboxID int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for sess := range s.watchers[mailboxID] {
		select {
		case sess.wake <- struct{}{}:
		default:
		}
	}
}

func (s *imapServer) watch(mailboxID int64, sess *imapSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watchers[mailboxID] == nil {
		s.watchers[mailboxID] = map[*imapSession]struct{}{}
	}
	s.watchers[mailboxID][sess] = struct{}{}
}

func (s *imapServer) unwatch(mailboxID int64, sess *imapSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.watchers[mailboxID], sess)
	if len(s.watchers[mailboxID]) == 0 {
		delete(s.watchers, mailboxID)
	}
}

// specialUse maps the standard folders to their RFC 6154 attributes, so that clients
// file sent mail, drafts, junk and deleted mail in the right place.
var specialUse = map[string]imap.MailboxAttr{
	"Sent":    imap.MailboxAttrSent,
	"Drafts":  imap.MailboxAttrDrafts,
	"Junk":    imap.MailboxAttrJunk,
	"Trash":   imap.MailboxAttrTrash,
	"Archive": imap.MailboxAttrArchive,
}

const imapDelim = '/'

var (
	imapMailboxFlags = []imap.Flag{imap.FlagSeen, imap.FlagAnswered, imap.FlagFlagged, imap.FlagDeleted, imap.FlagDraft,
		imap.FlagForwarded, imap.FlagJunk, imap.FlagNotJunk}
	imapPermanentFlags = append(append([]imap.Flag{}, imapMailboxFlags...), imap.FlagWildcard)
)

// ---------- session ----------

type imapSession struct {
	srv  *imapServer
	app  *App
	conn *imapserver.Conn
	user *User

	// Selected mailbox.
	mb       *Mailbox
	readOnly bool
	view     []imapViewMsg // what the client knows, in UID order
	gone     int           // entries of view marked gone
	modSeq   uint64        // changes up to this mod-sequence are reflected in view
	wake     chan struct{} // Notify
}

var (
	_ imapserver.SessionIMAP4rev2   = (*imapSession)(nil)
	_ imapserver.SessionQResync     = (*imapSession)(nil)
	_ imapserver.SessionAppendLimit = (*imapSession)(nil)
)

func imapNo(code imap.ResponseCode, text string) error {
	return &imap.Error{Type: imap.StatusResponseTypeNo, Code: code, Text: text}
}

var (
	errIMAPNoMailbox = imapNo(imap.ResponseCodeNonExistent, "No such mailbox")
	errIMAPReadOnly  = imapNo(imap.ResponseCodeCannot, "The mailbox is read-only (EXAMINE)")
)

func (s *imapSession) enabled(c imap.Cap) bool { return s.conn.EnabledCaps().Has(c) }

func (s *imapSession) Close() error {
	return s.Unselect()
}

func (s *imapSession) Login(username, password string) error {
	ip := addrIP(s.conn.NetConn().RemoteAddr())
	if banned, _ := s.app.guard.Banned(ip); banned {
		return imapNo(imap.ResponseCodeUnavailable, "Your address is blocked")
	}
	u, err := s.app.store.AuthAppPassword(username, password)
	if err != nil {
		return err
	}
	if u == nil {
		s.app.guard.Offense(ip, "auth")
		return imapserver.ErrAuthFailed
	}
	s.user = u
	return nil
}

func (s *imapSession) AppendLimit() uint32 {
	if n := s.app.cfg.MaxMessageBytes; n > 0 && n < math.MaxUint32 {
		return uint32(n)
	}
	return math.MaxUint32
}

func (s *imapSession) Namespace() (*imap.NamespaceData, error) {
	return &imap.NamespaceData{Personal: []imap.NamespaceDescriptor{{Prefix: "", Delim: imapDelim}}}, nil
}

func (s *imapSession) mailbox(name string) (*Mailbox, error) {
	mb, err := s.app.store.MailboxByName(s.user.ID, name)
	if err != nil {
		return nil, err
	}
	if mb == nil {
		return nil, errIMAPNoMailbox
	}
	return mb, nil
}

// ---------- mailboxes ----------

// cleanMailboxName validates a mailbox name given by a client.
func cleanMailboxName(name string) (string, error) {
	name = strings.TrimSuffix(name, string(imapDelim))
	bad := name == "" || strings.HasPrefix(name, string(imapDelim)) || strings.Contains(name, "//") ||
		strings.ContainsAny(name, "*%") || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f })
	if bad {
		return "", imapNo(imap.ResponseCodeCannot, "Invalid mailbox name")
	}
	return canonMailbox(name), nil
}

// ensureParents creates the superior names of a hierarchical name (RFC 3501 6.3.3).
func (s *imapSession) ensureParents(name string) error {
	for i := strings.IndexByte(name, imapDelim); i > 0; {
		if _, err := s.app.store.EnsureMailbox(s.user.ID, name[:i]); err != nil {
			return err
		}
		j := strings.IndexByte(name[i+1:], imapDelim)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return nil
}

func (s *imapSession) Create(name string, options *imap.CreateOptions) error {
	name, err := cleanMailboxName(name)
	if err != nil {
		return err
	}
	if mb, err := s.app.store.MailboxByName(s.user.ID, name); err != nil {
		return err
	} else if mb != nil {
		return imapNo(imap.ResponseCodeAlreadyExists, "Mailbox already exists")
	}
	if err := s.ensureParents(name); err != nil {
		return err
	}
	_, err = s.app.store.EnsureMailbox(s.user.ID, name)
	return err
}

func (s *imapSession) Delete(name string) error {
	if strings.EqualFold(name, "INBOX") {
		return imapNo(imap.ResponseCodeCannot, "INBOX cannot be deleted")
	}
	mb, err := s.mailbox(name)
	if err != nil {
		return err
	}
	if err := s.app.store.DeleteMailbox(mb); err != nil {
		return err
	}
	s.srv.Notify(mb.ID)
	return nil
}

func (s *imapSession) Rename(oldName, newName string, options *imap.RenameOptions) error {
	if strings.EqualFold(oldName, "INBOX") {
		return imapNo(imap.ResponseCodeCannot, "Renaming INBOX is not supported")
	}
	newName, err := cleanMailboxName(newName)
	if err != nil {
		return err
	}
	mb, err := s.mailbox(oldName)
	if err != nil {
		return err
	}
	all, err := s.app.store.Mailboxes(s.user.ID)
	if err != nil {
		return err
	}
	// Inferior names move along (RFC 3501 6.3.5).
	prefix := mb.Name + string(imapDelim)
	renames := map[*Mailbox]string{mb: newName}
	taken := map[string]bool{}
	for _, m := range all {
		taken[m.Name] = true
		if strings.HasPrefix(m.Name, prefix) {
			renames[m] = newName + string(imapDelim) + strings.TrimPrefix(m.Name, prefix)
		}
	}
	if newName == mb.Name || strings.HasPrefix(newName, prefix) {
		return imapNo(imap.ResponseCodeCannot, "Cannot rename a mailbox into itself")
	}
	for _, to := range renames {
		if taken[to] {
			return imapNo(imap.ResponseCodeAlreadyExists, "Mailbox already exists")
		}
	}
	if err := s.ensureParents(newName); err != nil {
		return err
	}
	for m, to := range renames {
		if err := s.app.store.RenameMailbox(m, to); err != nil {
			return err
		}
	}
	return nil
}

func (s *imapSession) Subscribe(name string) error   { return s.setSubscribed(name, true) }
func (s *imapSession) Unsubscribe(name string) error { return s.setSubscribed(name, false) }

func (s *imapSession) setSubscribed(name string, v bool) error {
	mb, err := s.mailbox(name)
	if err != nil {
		return err
	}
	return s.app.store.SetSubscribed(mb, v)
}

func (s *imapSession) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	if len(patterns) == 0 {
		// LIST "" "": the hierarchy delimiter and root name.
		return w.WriteList(&imap.ListData{Attrs: []imap.MailboxAttr{imap.MailboxAttrNoSelect}, Delim: imapDelim})
	}
	mbs, err := s.app.store.Mailboxes(s.user.ID)
	if err != nil {
		return err
	}
	byName := map[string]*Mailbox{}
	hasChildren := map[string]bool{}
	subscribedChild := map[string]bool{}
	names := []string{}
	for _, mb := range mbs {
		if _, ok := byName[mb.Name]; !ok {
			names = append(names, mb.Name)
		}
		byName[mb.Name] = mb
	}
	for _, mb := range mbs {
		// Parents that do not exist themselves are listed as \Noselect.
		for i := strings.LastIndexByte(mb.Name, imapDelim); i > 0; i = strings.LastIndexByte(mb.Name[:i], imapDelim) {
			parent := mb.Name[:i]
			hasChildren[parent] = true
			if mb.Subscribed {
				subscribedChild[parent] = true
			}
			if _, ok := byName[parent]; !ok {
				byName[parent] = nil
				names = append(names, parent)
			}
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "INBOX") != (names[j] == "INBOX") {
			return names[i] == "INBOX"
		}
		return names[i] < names[j]
	})
	for i, p := range patterns {
		// INBOX is case-insensitive.
		if len(p) >= 5 && strings.EqualFold(p[:5], "INBOX") && (len(p) == 5 || p[5] == imapDelim) {
			patterns[i] = "INBOX" + p[5:]
		}
	}
	for _, name := range names {
		matched := false
		for _, p := range patterns {
			if imapserver.MatchList(name, imapDelim, ref, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		mb := byName[name]
		selected := true
		if options.SelectSubscribed && (mb == nil || !mb.Subscribed) {
			selected = false
		}
		if options.SelectSpecialUse && (mb == nil || specialUse[name] == "") {
			selected = false
		}
		var childInfo *imap.ListDataChildInfo
		if options.SelectRecursiveMatch && subscribedChild[name] {
			childInfo = &imap.ListDataChildInfo{Subscribed: true}
		}
		if !selected && childInfo == nil {
			continue
		}
		data := &imap.ListData{Delim: imapDelim, Mailbox: name, ChildInfo: childInfo}
		if mb == nil {
			data.Attrs = append(data.Attrs, imap.MailboxAttrNoSelect)
		}
		if hasChildren[name] {
			data.Attrs = append(data.Attrs, imap.MailboxAttrHasChildren)
		} else {
			data.Attrs = append(data.Attrs, imap.MailboxAttrHasNoChildren)
		}
		if attr := specialUse[name]; attr != "" && mb != nil {
			data.Attrs = append(data.Attrs, attr)
		}
		if mb != nil && mb.Subscribed && (options.ReturnSubscribed || options.SelectSubscribed) {
			data.Attrs = append(data.Attrs, imap.MailboxAttrSubscribed)
		}
		if options.ReturnStatus != nil && mb != nil && selected {
			data.Status = s.statusOf(mb, options.ReturnStatus)
		}
		if err := w.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

func (s *imapSession) Status(name string, options *imap.StatusOptions) (*imap.StatusData, error) {
	mb, err := s.mailbox(name)
	if err != nil {
		return nil, err
	}
	return s.statusOf(mb, options), nil
}

func (s *imapSession) statusOf(mb *Mailbox, options *imap.StatusOptions) *imap.StatusData {
	data := &imap.StatusData{Mailbox: mb.Name, UIDNext: imap.UID(mb.UIDNext), UIDValidity: mb.UIDValidity, HighestModSeq: mb.HighestModSeq}
	if options.NumMessages || options.NumUnseen || options.Size {
		c := s.app.store.Counts(mb.ID)
		total, unseen := uint32(c.Total), uint32(c.Unseen)
		data.NumMessages, data.NumUnseen, data.Size = &total, &unseen, &c.Size
	}
	if options.NumDeleted {
		n := s.app.store.imapCountDeleted(mb.ID)
		data.NumDeleted = &n
	}
	if options.NumRecent {
		data.NumRecent = new(uint32)
	}
	if options.AppendLimit {
		n := s.AppendLimit()
		data.AppendLimit = &n
	}
	if options.DeletedStorage {
		data.DeletedStorage = new(int64)
	}
	return data
}

// ---------- selected state ----------

func (s *imapSession) Select(name string, options *imap.SelectOptions) (*imap.SelectData, error) {
	s.Unselect()
	mb, err := s.mailbox(name)
	if err != nil {
		return nil, err
	}
	// The mod-sequence is read before the list, so changes made in between are
	// reported again rather than missed.
	view, firstUnseen, err := s.app.store.imapView(mb.ID)
	if err != nil {
		return nil, err
	}
	s.mb, s.view, s.gone, s.modSeq, s.readOnly = mb, view, 0, mb.HighestModSeq, options.ReadOnly
	s.srv.watch(mb.ID, s)
	uidNext := mb.UIDNext
	if n := len(view); n > 0 && view[n-1].uid >= uidNext {
		uidNext = view[n-1].uid + 1
	}
	return &imap.SelectData{
		Flags:             imapMailboxFlags,
		PermanentFlags:    imapPermanentFlags,
		NumMessages:       uint32(len(view)),
		FirstUnseenSeqNum: firstUnseen,
		UIDNext:           imap.UID(uidNext),
		UIDValidity:       mb.UIDValidity,
		HighestModSeq:     mb.HighestModSeq,
	}, nil
}

func (s *imapSession) Unselect() error {
	if s.mb != nil {
		s.srv.unwatch(s.mb.ID, s)
	}
	s.mb, s.view, s.gone, s.modSeq = nil, nil, 0, 0
	return nil
}

func (s *imapSession) Poll(w *imapserver.UpdateWriter, allowExpunge bool) error {
	if s.mb == nil {
		return nil
	}
	return s.sync(w, allowExpunge)
}

func (s *imapSession) Idle(w *imapserver.UpdateWriter, stop <-chan struct{}) error {
	if s.mb == nil {
		return nil
	}
	// Changes made through Notify-aware paths arrive at once; the timer catches anything
	// else (another server process on the same data directory, for example).
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := s.sync(w, true); err != nil {
			return err
		}
		select {
		case <-stop:
			return nil
		case <-s.wake:
		case <-t.C:
		}
	}
}

// index returns the position of uid in the view, or -1.
func (s *imapSession) index(uid uint32) int {
	i := sort.Search(len(s.view), func(i int) bool { return s.view[i].uid >= uid })
	if i < len(s.view) && s.view[i].uid == uid {
		return i
	}
	return -1
}

func (s *imapSession) maxUID() uint32 {
	if len(s.view) == 0 {
		return 0
	}
	return s.view[len(s.view)-1].uid
}

func (s *imapSession) markGone(i int) {
	if !s.view[i].gone {
		s.view[i].gone = true
		s.gone++
	}
}

// expungeWriter is what UpdateWriter, ExpungeWriter and MoveWriter have in common.
type expungeWriter interface {
	WriteExpunge(seqNum uint32) error
	WriteVanished(uids imap.UIDSet) error
}

// flushGone tells the client about expunged messages and drops them from the view:
// one VANISHED response once QRESYNC is enabled, otherwise EXPUNGE responses from the
// highest sequence number down, so that each number is valid when it is read.
func (s *imapSession) flushGone(w expungeWriter) error {
	if s.gone == 0 {
		return nil
	}
	if s.enabled(imap.CapQResync) {
		var uids imap.UIDSet
		for _, v := range s.view {
			if v.gone {
				uids.AddNum(imap.UID(v.uid))
			}
		}
		if err := w.WriteVanished(uids); err != nil {
			return err
		}
	} else {
		for i := len(s.view) - 1; i >= 0; i-- {
			if s.view[i].gone {
				if err := w.WriteExpunge(uint32(i + 1)); err != nil {
					return err
				}
			}
		}
	}
	keep := s.view[:0]
	for _, v := range s.view {
		if !v.gone {
			keep = append(keep, v)
		}
	}
	s.view, s.gone = keep, 0
	return nil
}

// sync brings the client up to date with the database: expunges (when allowed), then
// new messages (EXISTS), then flag changes (FETCH, with MODSEQ under CONDSTORE).
func (s *imapSession) sync(w *imapserver.UpdateWriter, allowExpunge bool) error {
	mb, err := s.app.store.MailboxByID(s.mb.ID)
	if err != nil {
		return err
	}
	var changed []*Message
	switch {
	case mb == nil:
		// Deleted under us: everything is gone.
		for i := range s.view {
			s.markGone(i)
		}
	case mb.HighestModSeq != s.modSeq:
		s.mb = mb
		// Read the changes before the tombstones: a message expunged in between then
		// shows up as gone rather than as a change to a message the client never sees.
		if changed, err = s.app.store.ChangedSince(mb.ID, s.modSeq); err != nil {
			return err
		}
		uids, complete, err := s.app.store.ExpungedSince(mb, s.modSeq)
		if err != nil {
			return err
		}
		if !complete {
			// The tombstones were pruned: compare with what exists.
			if uids, err = s.app.store.imapUIDs(mb.ID); err != nil {
				return err
			}
			exists := make(map[uint32]bool, len(uids))
			for _, u := range uids {
				exists[u] = true
			}
			for i, v := range s.view {
				if !exists[v.uid] {
					s.markGone(i)
				}
			}
		} else {
			for _, u := range uids {
				if i := s.index(u); i >= 0 {
					s.markGone(i)
				}
			}
		}
		s.modSeq = mb.HighestModSeq
	}

	if allowExpunge {
		if err := s.flushGone(w); err != nil {
			return err
		}
	}

	top := s.maxUID()
	added := false
	for _, m := range changed {
		if m.UID > top {
			s.view = append(s.view, imapViewMsg{uid: m.UID, modSeq: m.ModSeq})
			added = true
		}
	}
	if added {
		if err := w.WriteNumMessages(uint32(len(s.view))); err != nil {
			return err
		}
	}
	for _, m := range changed {
		if m.UID > top {
			continue
		}
		i := s.index(m.UID)
		if i < 0 || s.view[i].gone || m.ModSeq <= s.view[i].modSeq {
			continue
		}
		s.view[i].modSeq = m.ModSeq
		if err := w.WriteMessageFlagsModSeq(uint32(i+1), imap.UID(m.UID), imapFlagList(m.Flags), m.ModSeq); err != nil {
			return err
		}
	}
	return nil
}

// resolve returns the view positions a sequence or UID set names, in order. Numbers
// beyond the mailbox are ignored rather than refused.
func (s *imapSession) resolve(numSet imap.NumSet) ([]int, error) {
	n := len(s.view)
	var out []int
	switch set := numSet.(type) {
	case imap.SeqSet:
		for _, r := range set {
			a, b := r.Start, r.Stop
			if a == 0 {
				a = uint32(n)
			}
			if b == 0 {
				b = uint32(n)
			}
			if a > b {
				a, b = b, a
			}
			a = max(a, 1)
			b = min(b, uint32(n))
			for i := a; i <= b && i != 0; i++ {
				out = append(out, int(i-1))
			}
		}
	case imap.UIDSet:
		if imap.IsSearchRes(set) {
			return nil, &imap.Error{Type: imap.StatusResponseTypeBad, Text: "SEARCHRES is not supported"}
		}
		top := s.maxUID()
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
			for i := sort.Search(n, func(i int) bool { return s.view[i].uid >= a }); i < n && s.view[i].uid <= b; i++ {
				out = append(out, i)
			}
		}
	}
	sort.Ints(out)
	uniq := out[:0]
	for i, x := range out {
		if i == 0 || x != out[i-1] {
			uniq = append(uniq, x)
		}
	}
	return uniq, nil
}

// load fetches the database rows for view positions, skipping messages that are gone.
// The callback runs in view order, in batches.
func (s *imapSession) load(idx []int, withHeader bool, fn func(i int, m *imapMsg) error) error {
	for len(idx) > 0 {
		chunk := idx[:min(len(idx), 256)]
		idx = idx[len(chunk):]
		uids := make([]uint32, 0, len(chunk))
		for _, i := range chunk {
			if !s.view[i].gone {
				uids = append(uids, s.view[i].uid)
			}
		}
		msgs, err := s.app.store.imapMessages(s.mb.ID, uids, withHeader)
		if err != nil {
			return err
		}
		for _, i := range chunk {
			if m := msgs[s.view[i].uid]; m != nil && !s.view[i].gone {
				if err := fn(i, m); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func imapFlagList(flags []string) []imap.Flag {
	out := make([]imap.Flag, len(flags))
	for i, f := range flags {
		out[i] = imap.Flag(f)
	}
	return out
}
