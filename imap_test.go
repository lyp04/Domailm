package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// ---------- fixtures ----------

const imapInvoice = "From: Alice <alice@sender.example>\r\nTo: Carol <carol@example.org>\r\nCc: Dave <dave@example.net>\r\n" +
	"Subject: =?utf-8?b?5Y+R56Wo?= March\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nMessage-ID: <inv1@sender.example>\r\n" +
	"X-Ticket: T-77\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n您好，附上发票编号 INV-2026-0042，请查收。\r\n"

const imapReport = "From: Bob <bob@other.example>\r\nTo: carol@example.org\r\nSubject: Quarterly report\r\n" +
	"Date: Sun, 01 Feb 2026 09:00:00 +0000\r\nMessage-ID: <rep1@other.example>\r\nMIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=XX\r\n\r\n" +
	"--XX\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nNumbers are up.\r\n" +
	"--XX\r\nContent-Type: application/pdf; name=r.pdf\r\nContent-Disposition: attachment; filename=r.pdf\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--XX--\r\n"

const imapLunch = "From: Dave <dave@example.net>\r\nTo: carol@example.org\r\nSubject: Lunch\r\n" +
	"Date: Fri, 09 Jan 2026 11:00:00 +0000\r\nMessage-ID: <l1@example.net>\r\nX-Ticket: T-99\r\n\r\nSee you at noon.\r\n"

// imapEnv is an IMAP server on 127.0.0.1 over a fresh App with one user, carol, who
// receives mail for carol@example.org.
type imapEnv struct {
	t     *testing.T
	app   *App
	user  *User
	pass  string
	addr  string // implicit TLS
	plain string // STARTTLS
}

func newIMAPEnv(t *testing.T) *imapEnv {
	t.Helper()
	app := newTestApp(t)
	app.cfg.MaxMessageBytes = 1 << 20
	u := mustUser(t, app, &User{Username: "carol"})
	pw, err := app.store.CreateAppPassword(u.ID, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.store.CreateDomain(&Domain{Name: "example.org", OwnerID: u.ID, DKIMSelector: "s", DKIMKeyPEM: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := app.store.CreateRoute("carol@example.org", u.ID, false); err != nil {
		t.Fatal(err)
	}
	e := &imapEnv{t: t, app: app, user: u, pass: pw}
	listen := func(implicitTLS bool) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := app.guard.Listener(ln, imapListenerLimits)
		if implicitTLS {
			l = tls.NewListener(l, app.tls.Config())
		}
		go app.imap.serve(l)
		return ln.Addr().String()
	}
	e.addr = listen(true)
	e.plain = listen(false)
	t.Cleanup(func() { app.imap.server().Close() })
	return e
}

var imapTLS = &tls.Config{InsecureSkipVerify: true}

func (e *imapEnv) dial(h *imapclient.UnilateralDataHandler) *imapclient.Client {
	e.t.Helper()
	c, err := imapclient.DialTLS(e.addr, &imapclient.Options{TLSConfig: imapTLS, UnilateralDataHandler: h})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

func (e *imapEnv) login(h *imapclient.UnilateralDataHandler) *imapclient.Client {
	e.t.Helper()
	c := e.dial(h)
	if err := c.Login("carol", e.pass).Wait(); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *imapEnv) mailbox(name string) *Mailbox {
	e.t.Helper()
	mb, err := e.app.store.EnsureMailbox(e.user.ID, name)
	if err != nil {
		e.t.Fatal(err)
	}
	return mb
}

// put stores a message the way APPEND does, with a given internal date and flags.
func (e *imapEnv) put(mbName, raw string, date time.Time, flags ...string) *Message {
	e.t.Helper()
	mb := e.mailbox(mbName)
	sp, err := e.app.store.SpoolBytes([]byte(raw))
	if err != nil {
		e.t.Fatal(err)
	}
	defer sp.Close()
	h, hdr, _, err := readHeaderFrom(sp.Reader())
	if err != nil {
		e.t.Fatal(err)
	}
	meta := headerMeta(h)
	m := &Message{Flags: flags, Date: date, Size: sp.Size(), FromAddr: meta.FromAddr, FromName: meta.FromName,
		Subject: meta.Subject, MessageID: meta.MessageID, SentDate: meta.SentDate, ToAddrs: meta.ToAddrs}
	if m.BlobID, err = e.app.store.StoreSpool(sp); err != nil {
		e.t.Fatal(err)
	}
	text := indexFromContent(h, parseContent(sp.Reader()))
	if err := e.app.store.AddMessage(mb, NewMessage{Message: m, Header: hdr, Text: text}); err != nil {
		e.t.Fatal(err)
	}
	return m
}

// deliver hands a message to the normal local delivery path, which calls Notify.
func (e *imapEnv) deliver(raw string) {
	e.t.Helper()
	sp, err := e.app.store.SpoolBytes([]byte(raw))
	if err != nil {
		e.t.Fatal(err)
	}
	defer sp.Close()
	if err := e.app.Deliver(context.Background(), &Inbound{MailFrom: "alice@sender.example", Rcpts: []string{"carol@example.org"}, Msg: sp, Local: true}); err != nil {
		e.t.Fatal(err)
	}
}

func imapDay(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }

// ---------- raw protocol client, for what imapclient does not parse ----------

type imapRaw struct {
	t   *testing.T
	c   net.Conn
	r   *bufio.Reader
	tag int
}

func (e *imapEnv) raw() *imapRaw {
	e.t.Helper()
	c, err := tls.Dial("tcp", e.addr, imapTLS)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	r := &imapRaw{t: e.t, c: c, r: bufio.NewReader(c)}
	if g := r.line(); !strings.HasPrefix(g, "* OK") {
		e.t.Fatalf("greeting: %q", g)
	}
	r.ok(`LOGIN carol "` + e.pass + `"`)
	return r
}

var imapLiteralRE = regexp.MustCompile(`\{(\d+)\}$`)

// line reads one response line, with any literals in it inlined.
func (r *imapRaw) line() string {
	r.t.Helper()
	r.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var sb strings.Builder
	for {
		l, err := r.r.ReadString('\n')
		if err != nil {
			r.t.Fatalf("read: %v (after %q)", err, sb.String()+l)
		}
		l = strings.TrimRight(l, "\r\n")
		sb.WriteString(l)
		m := imapLiteralRE.FindStringSubmatch(l)
		if m == nil {
			return sb.String()
		}
		n, _ := strconv.Atoi(m[1])
		buf := make([]byte, n)
		if _, err := io.ReadFull(r.r, buf); err != nil {
			r.t.Fatal(err)
		}
		sb.Write(buf)
	}
}

// do sends a command and returns the untagged responses and the tagged status.
func (r *imapRaw) do(cmd string) (untagged []string, status string) {
	r.t.Helper()
	r.tag++
	tag := fmt.Sprintf("r%d", r.tag)
	if _, err := fmt.Fprintf(r.c, "%s %s\r\n", tag, cmd); err != nil {
		r.t.Fatal(err)
	}
	for {
		l := r.line()
		if strings.HasPrefix(l, tag+" ") {
			return untagged, strings.TrimPrefix(l, tag+" ")
		}
		untagged = append(untagged, l)
	}
}

func (r *imapRaw) ok(cmd string) []string {
	r.t.Helper()
	u, st := r.do(cmd)
	if !strings.HasPrefix(st, "OK") {
		r.t.Fatalf("%s: %s", cmd, st)
	}
	return u
}

// imapCode finds "[NAME n]" in the responses.
func imapCode(lines []string, name string) uint64 {
	re := regexp.MustCompile(`\[` + name + ` (\d+)\]`)
	for _, l := range lines {
		if m := re.FindStringSubmatch(l); m != nil {
			n, _ := strconv.ParseUint(m[1], 10, 64)
			return n
		}
	}
	return 0
}

func imapGrep(lines []string, re string) []string {
	var out []string
	rx := regexp.MustCompile(re)
	for _, l := range lines {
		if rx.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

func imapSearchUIDs(data *imap.SearchData) []imap.UID {
	if data == nil {
		return nil
	}
	return data.AllUIDs()
}

func imapHasFlag(flags []imap.Flag, f imap.Flag) bool {
	return slices.ContainsFunc(flags, func(x imap.Flag) bool { return strings.EqualFold(string(x), string(f)) })
}

func imapErrCode(err error) imap.ResponseCode {
	var e *imap.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ---------- tests ----------

func TestIMAPLogin(t *testing.T) {
	e := newIMAPEnv(t)

	// Without TLS the password may not be sent.
	c, err := imapclient.DialInsecure(e.plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	caps := c.Caps()
	if !caps.Has(imap.CapLoginDisabled) || !caps.Has(imap.CapStartTLS) {
		t.Errorf("plain caps = %v, want LOGINDISABLED and STARTTLS", caps)
	}
	if err := c.Login("carol", e.pass).Wait(); err == nil {
		t.Error("login over plain text succeeded")
	}
	c.Close()

	// After STARTTLS it may.
	c, err = imapclient.DialStartTLS(e.plain, &imapclient.Options{TLSConfig: imapTLS})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login("carol", e.pass).Wait(); err != nil {
		t.Errorf("login after STARTTLS: %v", err)
	}
	c.Close()

	// Implicit TLS: wrong password, unknown user, then the right one.
	if err := e.dial(nil).Login("carol", "not-the-password").Wait(); imapErrCode(err) != imap.ResponseCodeAuthenticationFailed {
		t.Errorf("bad password: %v", err)
	}
	if err := e.dial(nil).Login("mallory", e.pass).Wait(); imapErrCode(err) != imap.ResponseCodeAuthenticationFailed {
		t.Errorf("unknown user: %v", err)
	}
	c = e.login(nil)
	caps = c.Caps()
	for _, want := range []imap.Cap{imap.CapIMAP4rev1, imap.CapUIDPlus, imap.CapMove, imap.CapIdle, imap.CapSpecialUse,
		imap.CapCondStore, imap.CapQResync, imap.CapESearch, imap.Cap("APPENDLIMIT=1048576")} {
		if !caps.Has(want) {
			t.Errorf("missing capability %s in %v", want, caps)
		}
	}
	if err := c.Logout().Wait(); err != nil {
		t.Error(err)
	}
}

func TestIMAPListSpecialUse(t *testing.T) {
	e := newIMAPEnv(t)
	e.put("INBOX", imapLunch, time.Now())
	c := e.login(nil)
	if err := c.Create("Projects/2026", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if err := c.Create("Sent", nil).Wait(); imapErrCode(err) != imap.ResponseCodeAlreadyExists {
		t.Errorf("CREATE Sent: %v", err)
	}

	all, err := c.List("", "*", nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string][]imap.MailboxAttr{}
	for _, d := range all {
		if d.Delim != '/' {
			t.Errorf("%s: delimiter %q", d.Mailbox, d.Delim)
		}
		attrs[d.Mailbox] = d.Attrs
	}
	want := map[string]imap.MailboxAttr{
		"INBOX":         imap.MailboxAttrHasNoChildren,
		"Sent":          imap.MailboxAttrSent,
		"Drafts":        imap.MailboxAttrDrafts,
		"Junk":          imap.MailboxAttrJunk,
		"Trash":         imap.MailboxAttrTrash,
		"Archive":       imap.MailboxAttrArchive,
		"Projects":      imap.MailboxAttrHasChildren,
		"Projects/2026": imap.MailboxAttrHasNoChildren,
	}
	for name, attr := range want {
		got, ok := attrs[name]
		if !ok {
			t.Errorf("LIST is missing %s: %v", name, attrs)
		} else if !slices.Contains(got, attr) {
			t.Errorf("%s attributes %v, want %s", name, got, attr)
		}
	}
	if len(attrs) != len(want) {
		t.Errorf("LIST returned %v", attrs)
	}

	special, err := c.List("", "*", &imap.ListOptions{SelectSpecialUse: true}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range special {
		names = append(names, d.Mailbox)
	}
	slices.Sort(names)
	if strings.Join(names, ",") != "Archive,Drafts,Junk,Sent,Trash" {
		t.Errorf("LIST (SPECIAL-USE) = %v", names)
	}

	top, err := c.List("", "%", nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range top {
		if strings.Contains(d.Mailbox, "/") {
			t.Errorf(`LIST "%%" returned %s`, d.Mailbox)
		}
	}

	withStatus, err := c.List("", "INBOX", &imap.ListOptions{ReturnStatus: &imap.StatusOptions{NumMessages: true, NumUnseen: true}}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(withStatus) != 1 || withStatus[0].Status == nil || withStatus[0].Status.NumMessages == nil || *withStatus[0].Status.NumMessages != 1 {
		t.Errorf("LIST RETURN (STATUS) = %+v", withStatus)
	}

	// Renaming takes the children along; names travel as modified UTF-7.
	if err := c.Rename("Projects", "账单", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if err := c.Rename("INBOX", "Old", nil).Wait(); err == nil {
		t.Error("RENAME INBOX succeeded")
	}
	if err := c.Delete("账单/2026").Wait(); err != nil {
		t.Fatal(err)
	}
	all, err = c.List("", "账单*", nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Mailbox != "账单" || !slices.Contains(all[0].Attrs, imap.MailboxAttrHasNoChildren) {
		t.Errorf("after RENAME and DELETE: %+v", all)
	}
	if mb, _ := e.app.store.MailboxByName(e.user.ID, "账单"); mb == nil {
		t.Error("renamed mailbox is not stored under its UTF-8 name")
	}
}

func TestIMAPSelectFetch(t *testing.T) {
	e := newIMAPEnv(t)
	e.deliver(imapInvoice)
	c := e.login(nil)
	sel, err := c.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	inbox := e.mailbox("INBOX")
	if sel.NumMessages != 1 || sel.UIDNext != 2 || sel.UIDValidity != inbox.UIDValidity {
		t.Errorf("SELECT = %+v", sel)
	}
	// imapclient does not parse UNSEEN.
	if u := e.raw().ok("EXAMINE INBOX"); imapCode(u, "UNSEEN") != 1 {
		t.Errorf("EXAMINE: %q", u)
	}
	if !slices.Contains(sel.PermanentFlags, imap.FlagWildcard) {
		t.Errorf("PERMANENTFLAGS = %v", sel.PermanentFlags)
	}

	subject := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"Subject"}, Peek: true}
	whole := &imap.FetchItemBodySection{Peek: true}
	head := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: 12}}
	msgs, err := c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{
		UID: true, Flags: true, Envelope: true, RFC822Size: true, InternalDate: true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{subject, whole, head},
	}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("FETCH returned %d messages", len(msgs))
	}
	m := msgs[0]
	if m.UID != 1 || len(m.Flags) != 0 || m.InternalDate.IsZero() {
		t.Errorf("UID %d, FLAGS %v, INTERNALDATE %v", m.UID, m.Flags, m.InternalDate)
	}
	env := m.Envelope
	if env == nil {
		t.Fatal("no ENVELOPE")
	}
	if env.Subject != "发票 March" || env.MessageID != "inv1@sender.example" ||
		!env.Date.Equal(time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("envelope = %+v", env)
	}
	if len(env.From) != 1 || env.From[0].Name != "Alice" || env.From[0].Addr() != "alice@sender.example" {
		t.Errorf("envelope From = %+v", env.From)
	}
	if len(env.To) != 1 || env.To[0].Addr() != "carol@example.org" || len(env.Cc) != 1 || env.Cc[0].Addr() != "dave@example.net" {
		t.Errorf("envelope To/Cc = %+v %+v", env.To, env.Cc)
	}
	if len(env.ReplyTo) != 1 || env.ReplyTo[0].Addr() != "alice@sender.example" {
		t.Errorf("envelope Reply-To = %+v", env.ReplyTo)
	}
	if got := string(m.FindBodySection(subject)); got != "Subject: =?utf-8?b?5Y+R56Wo?= March\r\n\r\n" {
		t.Errorf("BODY[HEADER.FIELDS (SUBJECT)] = %q", got)
	}
	// Delivery adds trace fields in front of the stored file; IMAP sees one message.
	body := string(m.FindBodySection(whole))
	if int64(len(body)) != m.RFC822Size || !strings.HasPrefix(body, "Return-Path: <alice@sender.example>\r\n") || !strings.HasSuffix(body, imapInvoice) {
		t.Errorf("BODY[] is %d bytes (RFC822.SIZE %d): %q", len(body), m.RFC822Size, body)
	}
	if got := string(m.FindBodySection(head)); got != "Return-Path:" {
		t.Errorf("BODY[]<0.12> = %q", got)
	}
	bs, ok := m.BodyStructure.(*imap.BodyStructureSinglePart)
	if !ok || bs.Type != "text" || bs.Subtype != "plain" || bs.Params["charset"] != "utf-8" || bs.Text == nil || bs.Text.NumLines != 1 {
		t.Errorf("BODYSTRUCTURE = %#v", m.BodyStructure)
	}
	if want := len(imapInvoice) - strings.Index(imapInvoice, "\r\n\r\n") - 4; bs != nil && bs.Size != uint32(want) {
		t.Errorf("BODYSTRUCTURE size %d, want %d", bs.Size, want)
	}

	// A non-peek fetch sets \Seen and reports it.
	text := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierText}
	msgs, err = c.Fetch(imap.UIDSetNum(1), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{text}}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || string(msgs[0].FindBodySection(text)) != "您好，附上发票编号 INV-2026-0042，请查收。\r\n" || !imapHasFlag(msgs[0].Flags, imap.FlagSeen) {
		t.Errorf("BODY[TEXT] fetch = %+v", msgs)
	}
	// EXAMINE is read-only: no \Seen, no STORE.
	if _, err := c.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		t.Fatal(err)
	}
	if err := c.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err == nil {
		t.Error("STORE in an EXAMINEd mailbox succeeded")
	}
	// Out-of-range numbers are ignored.
	msgs, err = c.Fetch(imap.SeqSetNum(5), &imap.FetchOptions{Flags: true}).Collect()
	if err != nil || len(msgs) != 0 {
		t.Errorf("FETCH 5 = %v, %v", msgs, err)
	}
}

func TestIMAPAppendFetch(t *testing.T) {
	e := newIMAPEnv(t)
	c := e.login(nil)
	date := time.Date(2026, 1, 15, 8, 30, 0, 0, time.UTC)
	cmd := c.Append("Archive", int64(len(imapReport)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagFlagged, "$Work"}, Time: date})
	if _, err := cmd.Write([]byte(imapReport)); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := cmd.Wait()
	if err != nil {
		t.Fatal(err)
	}
	archive := e.mailbox("Archive")
	if data.UID != 1 || data.UIDValidity != archive.UIDValidity {
		t.Errorf("APPENDUID = %+v", data)
	}

	if _, err := c.Select("Archive", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	whole := &imap.FetchItemBodySection{Peek: true}
	part1 := &imap.FetchItemBodySection{Peek: true, Part: []int{1}}
	part2mime := &imap.FetchItemBodySection{Peek: true, Part: []int{2}, Specifier: imap.PartSpecifierMIME}
	textPart := &imap.FetchItemBodySection{Peek: true, Specifier: imap.PartSpecifierText, Partial: &imap.SectionPartial{Offset: 2, Size: 2}}
	msgs, err := c.Fetch(imap.UIDSetNum(1), &imap.FetchOptions{
		UID: true, Flags: true, RFC822Size: true, InternalDate: true, BodyStructure: &imap.FetchItemBodyStructure{},
		BodySection: []*imap.FetchItemBodySection{whole, part1, part2mime, textPart},
	}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("FETCH returned %d messages", len(msgs))
	}
	m := msgs[0]
	if got := string(m.FindBodySection(whole)); got != imapReport {
		t.Errorf("BODY[] = %q", got)
	}
	if m.RFC822Size != int64(len(imapReport)) || !m.InternalDate.Equal(date) {
		t.Errorf("RFC822.SIZE %d, INTERNALDATE %v", m.RFC822Size, m.InternalDate)
	}
	if !imapHasFlag(m.Flags, imap.FlagFlagged) || !imapHasFlag(m.Flags, "$Work") || imapHasFlag(m.Flags, imap.FlagSeen) {
		t.Errorf("FLAGS = %v", m.Flags)
	}
	if got := string(m.FindBodySection(part1)); got != "Numbers are up." {
		t.Errorf("BODY[1] = %q", got)
	}
	if got := string(m.FindBodySection(part2mime)); !strings.HasPrefix(got, "Content-Type: application/pdf") {
		t.Errorf("BODY[2.MIME] = %q", got)
	}
	if got := string(m.FindBodySection(textPart)); got != "XX" {
		t.Errorf("BODY[TEXT]<2.2> = %q", got)
	}
	mp, ok := m.BodyStructure.(*imap.BodyStructureMultiPart)
	if !ok || mp.Subtype != "mixed" || len(mp.Children) != 2 {
		t.Fatalf("BODYSTRUCTURE = %#v", m.BodyStructure)
	}
	if att, ok := mp.Children[1].(*imap.BodyStructureSinglePart); !ok || att.Type != "application" || att.Encoding != "base64" {
		t.Errorf("attachment structure = %#v", mp.Children[1])
	}

	// No such mailbox: the client should offer to create it.
	cmd = c.Append("Nowhere", 4, nil)
	cmd.Write([]byte("x\r\n\r"))
	cmd.Close()
	if _, err := cmd.Wait(); imapErrCode(err) != imap.ResponseCodeTryCreate {
		t.Errorf("APPEND to a missing mailbox: %v", err)
	}
	// Over APPENDLIMIT the literal is refused before it is sent.
	r := e.raw()
	if _, st := r.do("APPEND INBOX {2000000}"); !strings.HasPrefix(st, "NO [TOOBIG]") {
		t.Errorf("oversized APPEND: %s", st)
	}
}

func TestIMAPCondStore(t *testing.T) {
	e := newIMAPEnv(t)
	for range 3 {
		e.put("INBOX", imapLunch, time.Now())
	}
	c := e.login(nil)
	sel, err := c.Select("INBOX", &imap.SelectOptions{CondStore: true}).Wait()
	if err != nil {
		t.Fatal(err)
	}
	hms := sel.HighestModSeq
	if hms == 0 {
		t.Fatal("no HIGHESTMODSEQ")
	}
	all := imap.SeqSet{{Start: 1, Stop: 0}}
	msgs, err := c.Fetch(all, &imap.FetchOptions{Flags: true, ChangedSince: hms}).Collect()
	if err != nil || len(msgs) != 0 {
		t.Errorf("FETCH CHANGEDSINCE (nothing changed) = %v, %v", msgs, err)
	}

	stored, err := c.Store(imap.UIDSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].ModSeq <= hms || !imapHasFlag(stored[0].Flags, imap.FlagFlagged) {
		t.Fatalf("STORE = %+v", stored)
	}
	newMod := stored[0].ModSeq

	msgs, err = c.Fetch(all, &imap.FetchOptions{UID: true, Flags: true, ChangedSince: hms}).Collect()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].UID != 2 || msgs[0].ModSeq != newMod {
		t.Errorf("FETCH CHANGEDSINCE = %+v", msgs)
	}

	st, err := c.Status("INBOX", &imap.StatusOptions{HighestModSeq: true, NumMessages: true}).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if st.HighestModSeq != newMod {
		t.Errorf("STATUS HIGHESTMODSEQ = %d, want %d", st.HighestModSeq, newMod)
	}

	sd, err := c.UIDSearch(&imap.SearchCriteria{ModSeq: &imap.SearchCriteriaModSeq{ModSeq: hms + 1}}, nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if got := imapSearchUIDs(sd); !slices.Equal(got, []imap.UID{2}) || sd.ModSeq != newMod {
		t.Errorf("SEARCH MODSEQ = %v (MODSEQ %d)", got, sd.ModSeq)
	}

	// UNCHANGEDSINCE: message 2 changed after hms, so its update fails and is
	// reported in [MODIFIED]; 1 and 3 are updated.
	r := e.raw()
	r.ok("SELECT INBOX (CONDSTORE)")
	u, status := r.do(fmt.Sprintf(`UID STORE 1:3 (UNCHANGEDSINCE %d) +FLAGS (\Answered)`, hms))
	if !strings.HasPrefix(status, "OK [MODIFIED 2]") {
		t.Errorf("conditional UID STORE: %s", status)
	}
	if got := imapGrep(u, `FETCH \(UID [13] FLAGS \(\\Answered\) MODSEQ \(\d+\)\)`); len(got) != 2 || len(imapGrep(u, `UID 2 `)) != 0 {
		t.Errorf("conditional UID STORE responses: %q", u)
	}
	if _, status = r.do(fmt.Sprintf(`STORE 2 (UNCHANGEDSINCE %d) -FLAGS (\Flagged)`, hms)); !strings.HasPrefix(status, "OK [MODIFIED 2]") {
		t.Errorf("conditional STORE: %s", status)
	}
	msgs, err = c.Fetch(imap.UIDSetNum(2), &imap.FetchOptions{Flags: true}).Collect()
	if err != nil || len(msgs) != 1 || !imapHasFlag(msgs[0].Flags, imap.FlagFlagged) || imapHasFlag(msgs[0].Flags, imap.FlagAnswered) {
		t.Errorf("message 2 after failed STOREs: %+v, %v", msgs, err)
	}
	// Another client with the mailbox selected hears about the change.
	fetched := make(chan *imapclient.FetchMessageBuffer, 10)
	c2 := e.login(&imapclient.UnilateralDataHandler{Fetch: func(m *imapclient.FetchMessageData) {
		buf, _ := m.Collect()
		fetched <- buf
	}})
	if _, err := c2.Select("INBOX", &imap.SelectOptions{CondStore: true}).Wait(); err != nil {
		t.Fatal(err)
	}
	r.ok(`STORE 3 +FLAGS.SILENT (\Seen)`)
	if err := c2.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-fetched:
		if m.SeqNum != 3 || m.UID != 3 || !imapHasFlag(m.Flags, imap.FlagSeen) || m.ModSeq <= newMod {
			t.Errorf("unsolicited FETCH = %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Error("no unsolicited FETCH after another session's STORE")
	}
}

func TestIMAPQResync(t *testing.T) {
	e := newIMAPEnv(t)
	for range 3 {
		e.put("INBOX", imapLunch, time.Now())
	}
	r1 := e.raw()
	if u := r1.ok("ENABLE QRESYNC"); len(imapGrep(u, `^\* ENABLED QRESYNC`)) != 1 {
		t.Errorf("ENABLE: %q", u)
	}
	u := r1.ok("SELECT INBOX")
	hms, validity := imapCode(u, "HIGHESTMODSEQ"), imapCode(u, "UIDVALIDITY")
	if hms == 0 || validity == 0 {
		t.Fatalf("SELECT: %q", u)
	}

	// Another client, without QRESYNC, expunges UID 2 and flags UID 3.
	var expunged []uint32
	c := e.login(&imapclient.UnilateralDataHandler{Expunge: func(seq uint32) { expunged = append(expunged, seq) }})
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if err := c.Store(imap.UIDSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagDeleted}, Silent: true}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Expunge().Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Store(imap.UIDSetNum(3), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}, Silent: true}, nil).Close(); err != nil {
		t.Fatal(err)
	}

	// The QRESYNC client learns of the expunge as VANISHED, then of the new flags.
	u = r1.ok("NOOP")
	if len(imapGrep(u, `^\* VANISHED 2$`)) != 1 || len(imapGrep(u, `EXPUNGE`)) != 0 ||
		len(imapGrep(u, `^\* 2 FETCH \(UID 3 FLAGS \(\\Flagged\) MODSEQ \(\d+\)\)$`)) != 1 {
		t.Errorf("NOOP after changes: %q", u)
	}

	// A client reconnecting with what it knew gets only the differences.
	r2 := e.raw()
	r2.ok("ENABLE QRESYNC")
	u = r2.ok(fmt.Sprintf("SELECT INBOX (QRESYNC (%d %d 1:3))", validity, hms))
	if len(imapGrep(u, `^\* VANISHED \(EARLIER\) 2$`)) != 1 || len(imapGrep(u, `^\* 2 EXISTS$`)) != 1 {
		t.Errorf("QRESYNC SELECT: %q", u)
	}
	if f := imapGrep(u, `FETCH`); len(f) != 1 || !strings.Contains(f[0], "UID 3") || !strings.Contains(f[0], `\Flagged`) {
		t.Errorf("QRESYNC SELECT changes: %q", f)
	}
	// A stale UIDVALIDITY means a full resync: no VANISHED.
	u = r2.ok(fmt.Sprintf("SELECT INBOX (QRESYNC (%d %d))", validity+1, hms))
	if len(imapGrep(u, `VANISHED|FETCH`)) != 0 {
		t.Errorf("QRESYNC SELECT with another UIDVALIDITY: %q", u)
	}
	u = r2.ok(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", hms))
	if len(imapGrep(u, `^\* VANISHED \(EARLIER\) 2$`)) != 1 || len(imapGrep(u, `FETCH \(.*UID 3`)) != 1 || len(imapGrep(u, `UID 1`)) != 0 {
		t.Errorf("UID FETCH (CHANGEDSINCE VANISHED): %q", u)
	}

	// Its own EXPUNGE is reported as VANISHED too; the other client gets EXPUNGE.
	r2.ok(`UID STORE 1 +FLAGS.SILENT (\Deleted)`)
	if u = r2.ok("EXPUNGE"); len(imapGrep(u, `^\* VANISHED 1$`)) != 1 || len(imapGrep(u, `EXPUNGE`)) != 0 {
		t.Errorf("EXPUNGE under QRESYNC: %q", u)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(expunged, []uint32{1}) {
		t.Errorf("EXPUNGE seen by the other client: %v, want [1]", expunged)
	}

	// QRESYNC must be enabled first; VANISHED needs it as well.
	r3 := e.raw()
	if _, st := r3.do(fmt.Sprintf("SELECT INBOX (QRESYNC (%d %d))", validity, hms)); !strings.HasPrefix(st, "BAD") {
		t.Errorf("QRESYNC SELECT without ENABLE: %s", st)
	}
	r3.ok("SELECT INBOX (CONDSTORE)")
	if _, st := r3.do(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", hms)); !strings.HasPrefix(st, "BAD") {
		t.Errorf("VANISHED without QRESYNC: %s", st)
	}
}

func TestIMAPMoveCopy(t *testing.T) {
	e := newIMAPEnv(t)
	e.put("INBOX", imapInvoice, time.Now())
	e.put("INBOX", imapReport, time.Now(), `\Flagged`)
	e.put("INBOX", imapLunch, time.Now())
	var expunged []uint32
	c := e.login(&imapclient.UnilateralDataHandler{Expunge: func(seq uint32) { expunged = append(expunged, seq) }})
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}

	cd, err := c.Copy(imap.UIDSetNum(1, 3), "Archive").Wait()
	if err != nil {
		t.Fatal(err)
	}
	archive := e.mailbox("Archive")
	if cd.UIDValidity != archive.UIDValidity || cd.SourceUIDs.String() != "1,3" || cd.DestUIDs.String() != "1:2" {
		t.Errorf("COPYUID = %d %v %v", cd.UIDValidity, cd.SourceUIDs, cd.DestUIDs)
	}

	md, err := c.Move(imap.UIDSetNum(2), "Trash").Wait()
	if err != nil {
		t.Fatal(err)
	}
	trash := e.mailbox("Trash")
	if md.UIDValidity != trash.UIDValidity || md.SourceUIDs.String() != "2" || md.DestUIDs.String() != "1" {
		t.Errorf("MOVE COPYUID = %d %v %v", md.UIDValidity, md.SourceUIDs, md.DestUIDs)
	}
	if !slices.Equal(expunged, []uint32{2}) {
		t.Errorf("MOVE expunged %v, want [2]", expunged)
	}
	if n := e.app.store.Counts(e.mailbox("INBOX").ID).Total; n != 2 {
		t.Errorf("INBOX has %d messages after MOVE", n)
	}
	if n := e.app.store.Counts(archive.ID).Total; n != 2 {
		t.Errorf("Archive has %d messages after COPY", n)
	}

	if _, err := c.Copy(imap.UIDSetNum(1), "Nowhere").Wait(); imapErrCode(err) != imap.ResponseCodeTryCreate {
		t.Errorf("COPY to a missing mailbox: %v", err)
	}
	// Nothing to copy is not an error.
	if _, err := c.Copy(imap.UIDSetNum(99), "Archive").Wait(); err != nil {
		t.Errorf("COPY of nothing: %v", err)
	}

	// The moved message kept its content and flags.
	if _, err := c.Select("Trash", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	whole := &imap.FetchItemBodySection{Peek: true}
	msgs, err := c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{UID: true, Flags: true, BodySection: []*imap.FetchItemBodySection{whole}}).Collect()
	if err != nil || len(msgs) != 1 {
		t.Fatalf("FETCH in Trash: %v, %v", msgs, err)
	}
	if string(msgs[0].FindBodySection(whole)) != imapReport || !imapHasFlag(msgs[0].Flags, imap.FlagFlagged) {
		t.Errorf("moved message: flags %v, body %q", msgs[0].Flags, msgs[0].FindBodySection(whole))
	}
}

func TestIMAPSearch(t *testing.T) {
	e := newIMAPEnv(t)
	e.put("INBOX", imapInvoice, imapDay(2026, 3, 10))                     // UID 1
	e.put("INBOX", imapReport, imapDay(2026, 2, 10), `\Flagged`, `\Seen`) // UID 2
	e.put("INBOX", imapLunch, imapDay(2026, 1, 10), `\Seen`, `\Deleted`)  // UID 3
	c := e.login(nil)
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	smallest := int64(min(len(imapInvoice), len(imapReport), len(imapLunch)))

	for _, tc := range []struct {
		name string
		c    imap.SearchCriteria
		want []imap.UID
	}{
		{"all", imap.SearchCriteria{}, []imap.UID{1, 2, 3}},
		{"text CJK short", imap.SearchCriteria{Text: []string{"发票"}}, []imap.UID{1}},
		{"text CJK long", imap.SearchCriteria{Text: []string{"发票编号"}}, []imap.UID{1}},
		{"text in header", imap.SearchCriteria{Text: []string{"quarterly"}}, []imap.UID{2}},
		{"body", imap.SearchCriteria{Body: []string{"INV-2026"}}, []imap.UID{1}},
		{"body not header", imap.SearchCriteria{Body: []string{"Quarterly"}}, nil},
		{"subject", imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: "发票"}}}, []imap.UID{1}},
		{"from", imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "From", Value: "ALICE"}}}, []imap.UID{1}},
		{"to", imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "To", Value: "dave@"}}}, []imap.UID{1}},
		{"other header", imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "X-Ticket", Value: "t-99"}}}, []imap.UID{3}},
		{"header present", imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "X-Ticket"}}}, []imap.UID{1, 3}},
		{"flagged", imap.SearchCriteria{Flag: []imap.Flag{imap.FlagFlagged}}, []imap.UID{2}},
		{"unseen", imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}, []imap.UID{1}},
		{"seen undeleted", imap.SearchCriteria{Flag: []imap.Flag{imap.FlagSeen}, NotFlag: []imap.Flag{imap.FlagDeleted}}, []imap.UID{2}},
		{"since", imap.SearchCriteria{Since: imapDay(2026, 2, 1)}, []imap.UID{1, 2}},
		{"before", imap.SearchCriteria{Before: imapDay(2026, 2, 1)}, []imap.UID{3}},
		{"on", imap.SearchCriteria{Since: imapDay(2026, 2, 10), Before: imapDay(2026, 2, 11)}, []imap.UID{2}},
		{"sentbefore", imap.SearchCriteria{SentBefore: imapDay(2026, 2, 15)}, []imap.UID{2, 3}},
		{"sentsince", imap.SearchCriteria{SentSince: imapDay(2026, 2, 15)}, []imap.UID{1}},
		{"smaller", imap.SearchCriteria{Smaller: smallest + 1}, []imap.UID{3}},
		{"larger", imap.SearchCriteria{Larger: smallest}, []imap.UID{1, 2}},
		{"or", imap.SearchCriteria{Or: [][2]imap.SearchCriteria{{{Flag: []imap.Flag{imap.FlagFlagged}}, {Text: []string{"noon"}}}}}, []imap.UID{2, 3}},
		{"not", imap.SearchCriteria{Not: []imap.SearchCriteria{{Text: []string{"发票"}}}}, []imap.UID{2, 3}},
		{"uid range", imap.SearchCriteria{UID: []imap.UIDSet{{{Start: 2, Stop: 0}}}}, []imap.UID{2, 3}},
		{"seq range", imap.SearchCriteria{SeqNum: []imap.SeqSet{imap.SeqSetNum(1, 3)}}, []imap.UID{1, 3}},
		{"many uid ranges", imap.SearchCriteria{UID: []imap.UIDSet{imap.UIDSetNum(1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29,
			31, 33, 35, 37, 39, 41, 43, 45, 47, 49, 51, 53, 55, 57, 59, 61, 63, 65, 67, 69, 71)}}, []imap.UID{1, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := c.UIDSearch(&tc.c, nil).Wait()
			if err != nil {
				t.Fatal(err)
			}
			if got := imapSearchUIDs(sd); !slices.Equal(got, tc.want) {
				t.Errorf("UID SEARCH = %v, want %v", got, tc.want)
			}
		})
	}

	// Plain SEARCH answers with sequence numbers.
	sd, err := c.Search(&imap.SearchCriteria{Text: []string{"noon"}}, nil).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if got := sd.AllSeqNums(); !slices.Equal(got, []uint32{3}) {
		t.Errorf("SEARCH = %v", got)
	}
	// ESEARCH.
	sd, err = c.UIDSearch(&imap.SearchCriteria{Flag: []imap.Flag{imap.FlagSeen}}, &imap.SearchOptions{ReturnMin: true, ReturnMax: true, ReturnCount: true}).Wait()
	if err != nil {
		t.Fatal(err)
	}
	if sd.Min != 2 || sd.Max != 3 || sd.Count != 2 {
		t.Errorf("ESEARCH = %+v", sd)
	}
}

func TestIMAPIdle(t *testing.T) {
	e := newIMAPEnv(t)
	exists := make(chan uint32, 10)
	c := e.login(&imapclient.UnilateralDataHandler{Mailbox: func(d *imapclient.UnilateralDataMailbox) {
		if d.NumMessages != nil {
			exists <- *d.NumMessages
		}
	}})
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	idle, err := c.Idle()
	if err != nil {
		t.Fatal(err)
	}
	wait := func(want uint32) {
		t.Helper()
		select {
		case n := <-exists:
			if n != want {
				t.Errorf("EXISTS %d, want %d", n, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no EXISTS %d while idling", want)
		}
	}
	// Delivery notifies the server itself...
	e.deliver(imapInvoice)
	wait(1)
	// ...and so does anything else that calls Notify.
	e.put("INBOX", imapLunch, time.Now())
	e.app.imap.Notify(e.mailbox("INBOX").ID)
	wait(2)
	if err := idle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := idle.Wait(); err != nil {
		t.Fatal(err)
	}
	msgs, err := c.Fetch(imap.SeqSetNum(2), &imap.FetchOptions{UID: true}).Collect()
	if err != nil || len(msgs) != 1 || msgs[0].UID != 2 {
		t.Errorf("FETCH after IDLE: %v, %v", msgs, err)
	}
}
