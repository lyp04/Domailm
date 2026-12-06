package main

import (
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

const pageSize = 50

// IMAP system flags, as stored in the database.
const (
	flagSeen     = `\Seen`
	flagAnswered = `\Answered`
)

func (a *App) handleMailList(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	box := r.FormValue("box")
	if box == "" {
		box = "INBOX"
	}
	mb, err := a.store.MailboxByName(c.User.ID, box)
	if err != nil || mb == nil {
		http.NotFound(w, r)
		return
	}
	page, _ := strconv.Atoi(r.FormValue("page"))
	if page < 1 {
		page = 1
	}
	q := strings.TrimSpace(r.FormValue("q"))
	var msgs []*Message
	if q != "" {
		msgs, err = a.store.SearchMailbox(mb.ID, q, 201)
		page = 1
	} else {
		msgs, err = a.store.MessagesPage(mb.ID, pageSize+1, (page-1)*pageSize)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	limit := pageSize
	if q != "" {
		limit = 200
	}
	more := len(msgs) > limit
	if more {
		msgs = msgs[:limit]
	}
	type row struct {
		*Message
		Unread  bool
		Check   SenderCheck
		Snippet string
	}
	book := a.addressIndex(c.User)
	ids := make([]int64, len(msgs))
	for i, m := range msgs {
		ids[i] = m.ID
	}
	snips := a.store.Snippets(ids)
	rows := make([]row, len(msgs))
	for i, m := range msgs {
		rows[i] = row{m, !m.HasFlag(flagSeen), checkSender(book[strings.ToLower(m.RcptTo)], m), snips[m.ID]}
	}
	d := map[string]any{
		"Box": mb.Name, "Rows": rows, "Page": page, "Prev": page - 1, "Next": page + 1, "More": more, "Q": q,
		"Total": a.store.Counts(mb.ID).Total, "IsSent": mb.Name == "Sent" || mb.Name == "Drafts",
	}
	if q != "" {
		d["Pending"] = a.store.PendingIndex()
	}
	a.render(w, r, c, "mail_list", &pageData{Title: c.L.boxLabel(mb.Name), Nav: "box:" + mb.Name, D: d})
}

func (a *App) loadMessage(w http.ResponseWriter, r *http.Request, c *reqCtx) (*Message, *Mailbox) {
	m, err := a.store.MessageForUser(c.User.ID, formID(r, "id"))
	if err != nil || m == nil {
		http.NotFound(w, r)
		return nil, nil
	}
	mb, _ := a.store.MailboxByID(m.MailboxID)
	if mb == nil {
		http.NotFound(w, r)
		return nil, nil
	}
	return m, mb
}

// messageParts reads a message's header and readable content. Text is capped (see
// maxTextBytes) and attachments are only measured, so this is cheap even for huge mail.
func (a *App) messageParts(m *Message) (textproto.Header, MailContent, error) {
	rc, err := a.store.OpenMessage(m)
	if err != nil {
		return textproto.Header{}, MailContent{}, err
	}
	defer rc.Close()
	h, hdr, br, err := readHeaderFrom(rc)
	if err != nil {
		return textproto.Header{}, MailContent{}, err
	}
	return h, parseContent(io.MultiReader(strings.NewReader(string(hdr)), br)), nil
}

func (a *App) handleMailView(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, mb := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	h, content, err := a.messageParts(m)
	if err != nil {
		http.Error(w, c.T("mail.err_read"), 500)
		return
	}
	if !m.HasFlag(flagSeen) {
		a.setFlags(mb, m, append(m.Flags, flagSeen))
	}
	a.render(w, r, c, "mail_view", &pageData{Title: m.Subject, Nav: "box:" + mb.Name, D: map[string]any{
		"M": m, "Box": mb.Name, "From": decodeHeader(h.Get("From")), "To": decodeHeader(h.Get("To")), "Cc": decodeHeader(h.Get("Cc")),
		"Text": content.PlainText(), "HasHTML": strings.TrimSpace(content.HTML) != "" && r.FormValue("plain") != "1",
		"CanHTML": strings.TrimSpace(content.HTML) != "", "Attachments": content.Attachments, "Truncated": content.Truncated,
		"InJunk": mb.Name == "Junk", "InTrash": mb.Name == "Trash",
		"Check": checkSender(a.addressIndex(c.User)[strings.ToLower(m.RcptTo)], m), "Tracked": m.external(),
	}})
}

// handleMailHTML serves the HTML body for the sandboxed iframe. The policy forbids
// scripts and all network loads, so remote images cannot track that the mail was read.
func (a *App) handleMailHTML(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _ := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	_, content, err := a.messageParts(m)
	if err != nil {
		http.Error(w, c.T("mail.err_read"), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	io.WriteString(w, `<!doctype html><meta charset="utf-8"><base target="_blank">`)
	io.WriteString(w, content.HTML)
}

func (a *App) handleMailRaw(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _ := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	rc, err := a.store.OpenMessage(m)
	if err != nil {
		http.Error(w, c.T("mail.err_read"), 500)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(m.Size, 10))
	io.Copy(w, rc)
}

func (a *App) handleAttachment(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _ := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil || n < 0 {
		http.NotFound(w, r)
		return
	}
	rc, err := a.store.OpenMessage(m)
	if err != nil {
		http.Error(w, c.T("mail.err_read"), 500)
		return
	}
	defer rc.Close()
	found, err := copyAttachment(rc, n, func(att Attachment) io.Writer {
		// Always download; never render attacker-supplied content in our origin.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename}))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		return w
	})
	if !found {
		http.NotFound(w, r)
	} else if err != nil {
		// Headers are already sent; the client sees a truncated download.
		return
	}
}

// ---------- changes that IMAP clients must hear about ----------

func (a *App) setFlags(mb *Mailbox, m *Message, flags []string) error {
	if err := a.store.SetFlags(m, flags); err != nil {
		return err
	}
	m.Flags = flags
	a.imap.Notify(mb.ID)
	return nil
}

func (a *App) removeMessage(mb *Mailbox, m *Message) error {
	if err := a.store.DeleteMessages([]*Message{m}); err != nil {
		return err
	}
	a.imap.Notify(mb.ID)
	return nil
}

func (a *App) moveMessage(u *User, mb *Mailbox, m *Message, destName string) error {
	dest, err := a.store.EnsureMailbox(u.ID, destName)
	if err != nil {
		return err
	}
	if dest.ID == mb.ID {
		return nil
	}
	if _, err := a.store.CopyMessage(m, dest); err != nil {
		return err
	}
	a.imap.Notify(dest.ID)
	return a.removeMessage(mb, m)
}

func withoutFlag(flags []string, f string) []string {
	var out []string
	for _, x := range flags {
		if !strings.EqualFold(x, f) {
			out = append(out, x)
		}
	}
	return out
}

func (a *App) handleMailAction(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, err := a.store.MessageForUser(c.User.ID, formID(r, "id"))
	if err != nil || m == nil {
		http.NotFound(w, r)
		return
	}
	mb, _ := a.store.MailboxByID(m.MailboxID)
	back := "/mail?box=" + urlQueryEscape(mb.Name)
	msg := ""
	switch r.FormValue("action") {
	case "delete":
		if mb.Name == "Trash" {
			err, msg = a.removeMessage(mb, m), c.T("mail.deleted_forever")
		} else {
			err, msg = a.moveMessage(c.User, mb, m, "Trash"), c.T("mail.moved_trash")
		}
	case "junk":
		err, msg = a.moveMessage(c.User, mb, m, "Junk"), c.T("mail.moved_junk")
	case "notjunk", "inbox":
		err, msg = a.moveMessage(c.User, mb, m, "INBOX"), c.T("mail.moved_inbox")
	case "archive":
		err, msg = a.moveMessage(c.User, mb, m, "Archive"), c.T("mail.archived")
	case "unread":
		err, msg = a.setFlags(mb, m, withoutFlag(m.Flags, flagSeen)), c.T("mail.marked_unread")
	}
	if err != nil {
		a.setFlash(w, "err", c.T("mail.err_action", "err", err))
	} else if msg != "" {
		a.setFlash(w, "ok", msg)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---------- compose & send ----------

func quote(text string) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimRight(text, "\r\n "), "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = "> " + l
	}
	return strings.Join(lines, "\n")
}

func prefixSubject(prefix, s string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), strings.ToLower(prefix)) {
		return s
	}
	return prefix + " " + s
}

func (a *App) handleCompose(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	d := map[string]any{"From": c.User.DefaultAddress}
	title := c.T("compose.title")
	if id := formID(r, "reply"); id != 0 {
		m, err := a.store.MessageForUser(c.User.ID, id)
		if err != nil || m == nil {
			http.NotFound(w, r)
			return
		}
		h, content, _ := a.messageParts(m)
		// Reply from the address the message was sent to.
		if m.RcptTo != "" && a.store.CanSendAs(c.User, m.RcptTo) {
			d["From"] = m.RcptTo
		}
		to := h.Get("Reply-To")
		if to == "" {
			to = h.Get("From")
		}
		d["To"] = decodeHeader(to)
		if r.FormValue("all") == "1" {
			var cc []string
			for _, field := range []string{"To", "Cc"} {
				if list, err := mail.ParseAddressList(decodeHeader(h.Get(field))); err == nil {
					for _, ad := range list {
						if !strings.EqualFold(ad.Address, m.RcptTo) && !strings.EqualFold(ad.Address, c.User.DefaultAddress) {
							cc = append(cc, ad.String())
						}
					}
				}
			}
			d["Cc"] = strings.Join(cc, ", ")
		}
		d["Subject"] = prefixSubject("Re:", m.Subject)
		d["Body"] = "\n\n" + c.T("compose.quote_header", "date", m.Date, "from", decodeHeader(h.Get("From"))) + "\n" + quote(content.PlainText()) + "\n"
		d["ReplyTo"] = m.ID
		title = c.T("mail.reply")
	} else if id := formID(r, "forward"); id != 0 {
		m, err := a.store.MessageForUser(c.User.ID, id)
		if err != nil || m == nil {
			http.NotFound(w, r)
			return
		}
		h, content, _ := a.messageParts(m)
		if m.RcptTo != "" && a.store.CanSendAs(c.User, m.RcptTo) {
			d["From"] = m.RcptTo
		}
		d["Subject"] = prefixSubject("Fwd:", m.Subject)
		d["Body"] = "\n\n" + c.T("compose.forward_header", "from", decodeHeader(h.Get("From")), "date", m.Date,
			"subject", m.Subject, "to", decodeHeader(h.Get("To"))) + "\n\n" + content.PlainText() + "\n"
		title = c.T("mail.forward")
	}
	d["MaxMB"] = a.cfg.MaxMessageBytes >> 20
	a.render(w, r, c, "compose", &pageData{Title: title, Nav: "compose", D: d})
}

func (a *App) handleSend(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	// Attachments grow by a third when base64-encoded; the encoded message is checked
	// against the limit again below.
	r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxMessageBytes)
	d := map[string]any{"MaxMB": a.cfg.MaxMessageBytes >> 20}
	fail := func(msg string) {
		a.render(w, r, c, "compose", &pageData{Title: c.T("compose.title"), Nav: "compose", Error: msg, D: d})
	}
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fail(c.T("compose.err_attachments_too_large", "mb", a.cfg.MaxMessageBytes*3/4>>20))
			return
		}
		http.Error(w, c.T("compose.err_form"), http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()
	for k, v := range map[string]any{"From": r.FormValue("from"), "To": r.FormValue("to"), "Cc": r.FormValue("cc"),
		"Subject": r.FormValue("subject"), "Body": r.FormValue("body"), "ReplyTo": formID(r, "reply_to")} {
		d[k] = v
	}
	_, from := parseOneAddr(r.FormValue("from"))
	if from == "" || !a.store.CanSendAs(c.User, from) {
		fail(c.T("compose.err_from"))
		return
	}
	to, err := parseAddrList(r.FormValue("to"))
	if err != nil || len(to) == 0 {
		fail(c.T("compose.err_to"))
		return
	}
	cc, err := parseAddrList(r.FormValue("cc"))
	if err != nil {
		fail(c.T("compose.err_cc"))
		return
	}

	conv := func(l []*mail.Address) (out []*gomail.Address) {
		for _, x := range l {
			out = append(out, &gomail.Address{Name: x.Name, Address: x.Address})
		}
		return
	}
	var hdr gomail.Header
	hdr.SetDate(time.Now())
	hdr.SetAddressList("From", []*gomail.Address{{Name: c.User.DisplayName, Address: from}})
	hdr.SetAddressList("To", conv(to))
	if len(cc) > 0 {
		hdr.SetAddressList("Cc", conv(cc))
	}
	hdr.SetSubject(r.FormValue("subject"))
	hdr.Set("Message-Id", "<"+randomToken(16)+"@"+a.Hostname()+">")

	var orig *Message
	if id := formID(r, "reply_to"); id != 0 {
		if orig, _ = a.store.MessageForUser(c.User.ID, id); orig != nil && orig.MessageID != "" {
			oh, _ := readHeader(a.store.Header(orig.ID))
			hdr.Set("In-Reply-To", "<"+orig.MessageID+">")
			hdr.Set("References", strings.TrimSpace(oh.Get("References")+" <"+orig.MessageID+">"))
		}
	}

	body := strings.ReplaceAll(strings.ReplaceAll(r.FormValue("body"), "\r\n", "\n"), "\n", "\r\n")
	files := r.MultipartForm.File["attachments"]

	// Build the message straight into a spool file: with attachments it can be tens of
	// megabytes.
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(writeComposed(pw, hdr, body, files))
	}()
	sp, err := a.store.NewSpool(pr, a.cfg.MaxMessageBytes)
	pr.Close()
	if err != nil {
		if errors.Is(err, errTooLarge) {
			fail(c.T("compose.err_too_large", "mb", a.cfg.MaxMessageBytes>>20))
		} else {
			fail(c.T("compose.err_build", "err", err))
		}
		return
	}
	defer sp.Close()

	var rcpts []string
	for _, x := range append(to, cc...) {
		rcpts = append(rcpts, x.Address)
	}
	sent, err := a.SubmitFromUser(context.Background(), c.User, from, rcpts, sp, false)
	if err != nil {
		fail(c.T("compose.err_send", "err", err))
		return
	}
	defer sent.Close()

	// Keep a copy in Sent and mark the original as answered.
	if err := a.saveSent(c.User, sent, from); err != nil {
		a.setFlash(w, "err", c.T("compose.err_save_sent", "err", err))
	} else {
		a.setFlash(w, "ok", c.T("compose.sent"))
	}
	if orig != nil && !orig.HasFlag(flagAnswered) {
		if mb, _ := a.store.MailboxByID(orig.MailboxID); mb != nil {
			a.setFlags(mb, orig, append(orig.Flags, flagAnswered))
		}
	}
	http.Redirect(w, r, "/mail?box=INBOX", http.StatusSeeOther)
}

func writeComposed(w io.Writer, hdr gomail.Header, body string, files []*multipart.FileHeader) error {
	if len(files) == 0 {
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		mw, err := gomail.CreateSingleInlineWriter(w, hdr)
		if err != nil {
			return err
		}
		io.WriteString(mw, body)
		return mw.Close()
	}
	mw, err := gomail.CreateWriter(w, hdr)
	if err != nil {
		return err
	}
	var ih gomail.InlineHeader
	ih.Set("Content-Type", "text/plain; charset=utf-8")
	tw, err := mw.CreateSingleInline(ih)
	if err != nil {
		return err
	}
	io.WriteString(tw, body)
	tw.Close()
	for _, fh := range files {
		f, err := fh.Open()
		if err != nil {
			return err
		}
		var ah gomail.AttachmentHeader
		ct := fh.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		ah.Set("Content-Type", ct)
		ah.SetFilename(fh.Filename)
		aw, err := mw.CreateAttachment(ah)
		if err != nil {
			f.Close()
			return err
		}
		_, err = io.Copy(aw, f)
		f.Close()
		if err != nil {
			return err
		}
		if err := aw.Close(); err != nil {
			return err
		}
	}
	return mw.Close()
}

// saveSent files a copy of a message the user sent from the web UI.
func (a *App) saveSent(u *User, sp *Spool, from string) error {
	mb, err := a.store.EnsureMailbox(u.ID, "Sent")
	if err != nil {
		return err
	}
	h, hdr, br, err := readHeaderFrom(sp.Reader())
	if err != nil {
		return err
	}
	meta := headerMeta(h)
	index := indexFromContent(h, parseContent(io.MultiReader(strings.NewReader(string(hdr)), br)))
	release := a.store.blobRef()
	defer release()
	blob, err := a.store.StoreSpool(sp)
	if err != nil {
		return err
	}
	m := &Message{Flags: []string{flagSeen}, Size: sp.Size(), BlobID: blob, MailFrom: from,
		FromAddr: meta.FromAddr, FromName: meta.FromName, Subject: meta.Subject, MessageID: meta.MessageID,
		SentDate: meta.SentDate, ToAddrs: meta.ToAddrs}
	if err := a.store.AddMessage(mb, NewMessage{Message: m, Header: hdr, Text: index}); err != nil {
		return err
	}
	a.imap.Notify(mb.ID)
	return nil
}
