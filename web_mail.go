package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	gomail "github.com/emersion/go-message/mail"
)

const pageSize = 50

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
	msgs, err := a.store.MessagesPage(mb.ID, pageSize+1, (page-1)*pageSize)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	more := len(msgs) > pageSize
	if more {
		msgs = msgs[:pageSize]
	}
	type row struct {
		*Message
		Unread bool
		Check  SenderCheck
	}
	book := a.addressIndex(c.User)
	rows := make([]row, len(msgs))
	for i, m := range msgs {
		rows[i] = row{m, !m.HasFlag(imap.SeenFlag), checkSender(book[strings.ToLower(m.RcptTo)], m)}
	}
	a.render(w, r, c, "mail_list", &pageData{Title: boxLabel(mb.Name), Nav: "box:" + mb.Name, D: map[string]any{
		"Box": mb.Name, "Rows": rows, "Page": page, "Prev": page - 1, "Next": page + 1, "More": more,
		"Total": a.store.Counts(mb.ID).Total, "IsSent": mb.Name == "Sent" || mb.Name == "Drafts",
	}})
}

func (a *App) loadMessage(w http.ResponseWriter, r *http.Request, c *reqCtx) (*Message, *Mailbox, []byte) {
	m, err := a.store.MessageForUser(c.User.ID, formID(r, "id"))
	if err != nil || m == nil {
		http.NotFound(w, r)
		return nil, nil, nil
	}
	mb, _ := a.store.MailboxByID(m.MailboxID)
	raw, err := a.store.GetBlob(m.BlobID)
	if err != nil || mb == nil {
		http.Error(w, "邮件内容读取失败", 500)
		return nil, nil, nil
	}
	return m, mb, raw
}

func (a *App) handleMailView(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, mb, raw := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	if !m.HasFlag(imap.SeenFlag) {
		a.setFlags(c.User, mb, m, append(m.Flags, imap.SeenFlag))
	}
	h, _ := readHeader(raw)
	content := parseContent(raw)
	a.render(w, r, c, "mail_view", &pageData{Title: m.Subject, Nav: "box:" + mb.Name, D: map[string]any{
		"M": m, "Box": mb.Name, "From": decodeHeader(h.Get("From")), "To": decodeHeader(h.Get("To")), "Cc": decodeHeader(h.Get("Cc")),
		"Text": content.PlainText(), "HasHTML": strings.TrimSpace(content.HTML) != "" && r.FormValue("plain") != "1",
		"CanHTML": strings.TrimSpace(content.HTML) != "", "Attachments": content.Attachments,
		"InJunk": mb.Name == "Junk", "InTrash": mb.Name == "Trash",
		"Check": checkSender(a.addressIndex(c.User)[strings.ToLower(m.RcptTo)], m), "Tracked": m.external(),
	}})
}

// handleMailHTML serves the HTML body for the sandboxed iframe. The policy forbids
// scripts and all network loads, so remote images cannot track that the mail was read.
func (a *App) handleMailHTML(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _, raw := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	io.WriteString(w, `<!doctype html><meta charset="utf-8"><base target="_blank">`)
	io.WriteString(w, parseContent(raw).HTML)
}

func (a *App) handleMailRaw(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _, raw := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(raw)
}

func (a *App) handleAttachment(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	m, _, raw := a.loadMessage(w, r, c)
	if m == nil {
		return
	}
	n, _ := strconv.Atoi(r.FormValue("n"))
	atts := parseContent(raw).Attachments
	if n < 0 || n >= len(atts) {
		http.NotFound(w, r)
		return
	}
	// Always download; never render attacker-supplied content in our origin.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": atts[n].Filename}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(atts[n].Data)
}

// ---------- changes that IMAP clients must hear about ----------

func (a *App) seqOf(mb *Mailbox, m *Message) uint32 {
	all, _ := a.store.MessagesByUID(mb.ID)
	for i, x := range all {
		if x.ID == m.ID {
			return uint32(i + 1)
		}
	}
	return 0
}

func (a *App) setFlags(u *User, mb *Mailbox, m *Message, flags []string) {
	m.Flags = flags
	a.store.SetFlags(m.ID, flags)
	if seq := a.seqOf(mb, m); seq > 0 {
		upd := imap.NewMessage(seq, []imap.FetchItem{imap.FetchFlags, imap.FetchUid})
		upd.Flags, upd.Uid = flags, m.UID
		a.imap.push(&backend.MessageUpdate{Update: backend.NewUpdate(u.Username, mb.Name), Message: upd})
	}
}

func (a *App) removeMessage(u *User, mb *Mailbox, m *Message) error {
	seq := a.seqOf(mb, m)
	if err := a.store.DeleteMessages([]*Message{m}); err != nil {
		return err
	}
	if seq > 0 {
		a.imap.push(&backend.ExpungeUpdate{Update: backend.NewUpdate(u.Username, mb.Name), SeqNum: seq})
	}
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
	if err := a.store.CopyMessage(m, dest); err != nil {
		return err
	}
	a.imap.notifyNew(u.ID, dest)
	return a.removeMessage(u, mb, m)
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
	back := "/mail?box=" + mb.Name
	switch r.FormValue("action") {
	case "delete":
		if mb.Name == "Trash" {
			err = a.removeMessage(c.User, mb, m)
		} else {
			err = a.moveMessage(c.User, mb, m, "Trash")
		}
	case "junk":
		err = a.moveMessage(c.User, mb, m, "Junk")
	case "notjunk", "inbox":
		err = a.moveMessage(c.User, mb, m, "INBOX")
	case "archive":
		err = a.moveMessage(c.User, mb, m, "Archive")
	case "unread":
		a.setFlags(c.User, mb, m, withoutFlag(m.Flags, imap.SeenFlag))
	}
	if err != nil {
		a.setFlash(w, "err", "操作失败："+err.Error())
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
	title := "写信"
	if id := formID(r, "reply"); id != 0 {
		m, err := a.store.MessageForUser(c.User.ID, id)
		if err != nil || m == nil {
			http.NotFound(w, r)
			return
		}
		raw, _ := a.store.GetBlob(m.BlobID)
		h, _ := readHeader(raw)
		content := parseContent(raw)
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
		d["Body"] = fmt.Sprintf("\n\n%s，%s 写道：\n%s\n", m.Date.Format("2006-01-02 15:04"), decodeHeader(h.Get("From")), quote(content.PlainText()))
		d["ReplyTo"] = m.ID
		title = "回复"
	} else if id := formID(r, "forward"); id != 0 {
		m, err := a.store.MessageForUser(c.User.ID, id)
		if err != nil || m == nil {
			http.NotFound(w, r)
			return
		}
		raw, _ := a.store.GetBlob(m.BlobID)
		h, _ := readHeader(raw)
		if m.RcptTo != "" && a.store.CanSendAs(c.User, m.RcptTo) {
			d["From"] = m.RcptTo
		}
		d["Subject"] = prefixSubject("Fwd:", m.Subject)
		d["Body"] = fmt.Sprintf("\n\n---------- 转发的邮件 ----------\n发件人: %s\n日期: %s\n主题: %s\n收件人: %s\n\n%s\n",
			decodeHeader(h.Get("From")), m.Date.Format("2006-01-02 15:04"), m.Subject, decodeHeader(h.Get("To")), parseContent(raw).PlainText())
		title = "转发"
	}
	a.render(w, r, c, "compose", &pageData{Title: title, Nav: "compose", D: d})
}

func (a *App) handleSend(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMessageBytes)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		http.Error(w, "表单过大或格式错误", http.StatusBadRequest)
		return
	}
	d := map[string]any{"From": r.FormValue("from"), "To": r.FormValue("to"), "Cc": r.FormValue("cc"),
		"Subject": r.FormValue("subject"), "Body": r.FormValue("body"), "ReplyTo": formID(r, "reply_to")}
	fail := func(msg string) {
		a.render(w, r, c, "compose", &pageData{Title: "写信", Nav: "compose", Error: msg, D: d})
	}
	_, from := parseOneAddr(r.FormValue("from"))
	if from == "" || !a.store.CanSendAs(c.User, from) {
		fail("发件地址无效，或者你没有权限用这个地址发信")
		return
	}
	to, err := parseAddrList(r.FormValue("to"))
	if err != nil || len(to) == 0 {
		fail("收件人地址格式不对")
		return
	}
	cc, err := parseAddrList(r.FormValue("cc"))
	if err != nil {
		fail("抄送地址格式不对")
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
			raw, _ := a.store.GetBlob(orig.BlobID)
			oh, _ := readHeader(raw)
			hdr.Set("In-Reply-To", "<"+orig.MessageID+">")
			hdr.Set("References", strings.TrimSpace(oh.Get("References")+" <"+orig.MessageID+">"))
		}
	}

	body := strings.ReplaceAll(strings.ReplaceAll(r.FormValue("body"), "\r\n", "\n"), "\n", "\r\n")
	var buf bytes.Buffer
	files := r.MultipartForm.File["attachments"]
	if len(files) == 0 {
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		mw, err := gomail.CreateSingleInlineWriter(&buf, hdr)
		if err != nil {
			fail("生成邮件失败：" + err.Error())
			return
		}
		io.WriteString(mw, body)
		mw.Close()
	} else {
		mw, err := gomail.CreateWriter(&buf, hdr)
		if err != nil {
			fail("生成邮件失败：" + err.Error())
			return
		}
		var ih gomail.InlineHeader
		ih.Set("Content-Type", "text/plain; charset=utf-8")
		tw, _ := mw.CreateSingleInline(ih)
		io.WriteString(tw, body)
		tw.Close()
		for _, fh := range files {
			f, err := fh.Open()
			if err != nil {
				fail("读取附件失败：" + err.Error())
				return
			}
			var ah gomail.AttachmentHeader
			ct := fh.Header.Get("Content-Type")
			if ct == "" {
				ct = "application/octet-stream"
			}
			ah.Set("Content-Type", ct)
			ah.SetFilename(fh.Filename)
			aw, _ := mw.CreateAttachment(ah)
			io.Copy(aw, f)
			aw.Close()
			f.Close()
		}
		mw.Close()
	}

	var rcpts []string
	for _, x := range append(to, cc...) {
		rcpts = append(rcpts, x.Address)
	}
	if err := a.SubmitFromUser(context.Background(), c.User, from, rcpts, buf.Bytes(), false); err != nil {
		fail("发送失败：" + err.Error())
		return
	}

	// Keep a copy in Sent and mark the original as answered.
	if sent, err := a.store.EnsureMailbox(c.User.ID, "Sent"); err == nil {
		if blob, err := a.store.PutBlob(buf.Bytes()); err == nil {
			a.store.AddMessage(sent, &Message{Flags: []string{imap.SeenFlag}, Size: int64(buf.Len()), BlobID: blob,
				FromAddr: from, FromName: c.User.DisplayName, Subject: r.FormValue("subject"),
				MessageID: cleanMsgID(hdr.Get("Message-Id")), MailFrom: from})
			a.imap.notifyNew(c.User.ID, sent)
		}
	}
	if orig != nil && !orig.HasFlag(imap.AnsweredFlag) {
		if mb, _ := a.store.MailboxByID(orig.MailboxID); mb != nil {
			a.setFlags(c.User, mb, orig, append(orig.Flags, imap.AnsweredFlag))
		}
	}
	a.setFlash(w, "ok", "已发送")
	http.Redirect(w, r, "/mail?box=INBOX", http.StatusSeeOther)
}
