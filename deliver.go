package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

// Categories the classifier can assign. Their order is the order shown in the UI.
var categories = []struct{ ID, Label, DefaultBox string }{
	{"personal", "个人往来", "INBOX"},
	{"notification", "通知 / 验证码 / 账单", "INBOX"},
	{"newsletter", "订阅资讯", "INBOX"},
	{"promotion", "广告推广", "Promotions"},
	{"spam", "垃圾邮件", "Junk"},
	{"phishing", "钓鱼 / 诈骗", "Junk"},
}

func categoryLabel(id string) string {
	for _, c := range categories {
		if c.ID == id {
			return c.Label
		}
	}
	return ""
}

// mailboxFor returns the folder a category is filed into.
func (a *App) mailboxFor(category string) string {
	for _, c := range categories {
		if c.ID == category {
			return a.store.GetDefault("ai_action_"+c.ID, c.DefaultBox)
		}
	}
	return "INBOX"
}

// Inbound is a message entering local mailboxes.
type Inbound struct {
	RemoteIP net.IP
	Helo     string
	MailFrom string
	Rcpts    []string
	Raw      []byte
	Local    bool // submitted by an authenticated local user; skip sender checks and classification
}

func readHeader(raw []byte) (textproto.Header, []byte) {
	br := bufio.NewReader(bytes.NewReader(raw))
	h, err := textproto.ReadHeader(br)
	if err != nil {
		return textproto.Header{}, raw
	}
	body, _ := io.ReadAll(br)
	return h, body
}

var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

func decodeHeader(v string) string {
	if d, err := wordDecoder.DecodeHeader(v); err == nil {
		return d
	}
	return v
}

func cleanMsgID(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "<"); i >= 0 {
		if j := strings.Index(v[i:], ">"); j > 0 {
			return v[i+1 : i+j]
		}
	}
	return strings.Trim(v, "<> ")
}

// Deliver files a message into the mailboxes of everyone who should receive it.
func (a *App) Deliver(ctx context.Context, in *Inbound) error {
	h, _ := readHeader(in.Raw)
	fromName, fromAddr := parseOneAddr(decodeHeader(h.Get("From")))
	subject := decodeHeader(h.Get("Subject"))
	msgID := cleanMsgID(h.Get("Message-Id"))

	authSummary, authHeader := "local", ""
	category, reason, override := "", "", ""
	verified := false
	if !in.Local {
		chk := a.CheckAuth(ctx, in.RemoteIP, in.Helo, in.MailFrom, fromAddr, in.Raw)
		verified = chk.Aligned
		authSummary, authHeader = chk.Summary(), chk.Header
		if chk.DMARC == "fail" && (chk.Policy == "quarantine" || chk.Policy == "reject") {
			category, reason = "spam", "发件域名的 DMARC 验证失败，且对方策略要求隔离或拒收"
		} else if a.store.Get("ai_enabled") == "1" {
			rules, _ := a.store.AIExceptions()
			if ex := senderException(rules, fromAddr, chk.Aligned); ex != nil {
				// A trusted sender skips the model entirely.
				override, reason = ex.Mailbox, "例外规则：发件人 "+ex.Value+"，未经 AI 分类"
			} else {
				cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
				c, err := a.Classify(cctx, ClassifyInput{From: h.Get("From"), To: strings.Join(in.Rcpts, ", "), Subject: subject, Auth: authSummary, Raw: in.Raw})
				cancel()
				if err != nil {
					log.Printf("AI 分类失败，按普通邮件投递: %v", err)
				} else {
					category, reason = c.Category, c.Reason
					if c.Rule != nil {
						override = c.Rule.Mailbox
						reason += "（命中例外规则：" + c.Rule.Value + "）"
					}
				}
			}
		}
	}
	target := a.mailboxFor(category)
	if override != "" {
		target = override
	}

	delivered := 0
	for _, rcpt := range in.Rcpts {
		res, err := a.store.Resolve(rcpt)
		if err != nil {
			return err
		}
		if res == nil {
			continue
		}
		var pre bytes.Buffer
		fmt.Fprintf(&pre, "Return-Path: <%s>\r\n", in.MailFrom)
		fmt.Fprintf(&pre, "Delivered-To: %s\r\n", strings.ToLower(rcpt))
		if in.Local {
			fmt.Fprintf(&pre, "Received: by %s (Domailm) for <%s>;\r\n\t%s\r\n", a.Hostname(), rcpt, time.Now().Format(time.RFC1123Z))
		} else {
			fmt.Fprintf(&pre, "Received: from %s ([%s])\r\n\tby %s (Domailm) with ESMTP for <%s>;\r\n\t%s\r\n",
				sanitizeHeaderValue(in.Helo), in.RemoteIP, a.Hostname(), rcpt, time.Now().Format(time.RFC1123Z))
			fmt.Fprintf(&pre, "Authentication-Results: %s\r\n", authHeader)
		}
		if category != "" {
			fmt.Fprintf(&pre, "X-Domailm-Category: %s\r\n", category)
		}
		raw := append(pre.Bytes(), in.Raw...)
		blob, err := a.store.PutBlob(raw)
		if err != nil {
			return err
		}
		for _, uid := range res.Users {
			mb, err := a.store.EnsureMailbox(uid, target)
			if err != nil {
				return err
			}
			m := &Message{Size: int64(len(raw)), BlobID: blob, RcptTo: strings.ToLower(rcpt), MailFrom: in.MailFrom,
				FromAddr: fromAddr, FromName: fromName, Subject: subject, MessageID: msgID,
				Category: category, AIReason: reason, Auth: authSummary}
			if err := a.store.AddMessage(mb, m); err != nil {
				return err
			}
			if !in.Local {
				if err := a.store.RecordAddressSender(uid, rcpt, senderDomain(fromAddr, in.MailFrom), verified, m.Date); err != nil {
					log.Printf("记录地址来信方失败: %v", err)
				}
			}
			a.imap.notifyNew(uid, mb)
			delivered++
		}
		if category != "spam" && category != "phishing" {
			a.maybeAutoReply(ctx, in, h, rcpt, msgID, subject)
		}
	}
	if delivered == 0 {
		return fmt.Errorf("no local recipient for %v", in.Rcpts)
	}
	return nil
}

func sanitizeHeaderValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

var noReplyLocal = regexp.MustCompile(`(?i)^(mailer-daemon|postmaster|no-?reply|do-?not-?reply|bounces?|notifications?)$|-bounces?$|^bounces?[-+]|^owner-|-request$|^noreply[-+]|^no-reply[-+]`)

// maybeAutoReply sends the configured auto-reply for the address the message was sent to,
// following RFC 3834: never answer automated or list mail, and answer each sender at most
// once per interval.
func (a *App) maybeAutoReply(ctx context.Context, in *Inbound, h textproto.Header, rcpt, msgID, subject string) {
	ar, err := a.store.MatchAutoReply(rcpt)
	if err != nil || ar == nil || in.MailFrom == "" {
		return
	}
	local, _, ok := splitAddr(in.MailFrom)
	if !ok || noReplyLocal.MatchString(local) || strings.EqualFold(in.MailFrom, rcpt) {
		return
	}
	if v := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); v != "" && v != "no" {
		return
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "junk", "list":
		return
	}
	for _, k := range []string{"List-Id", "List-Unsubscribe", "X-Auto-Response-Suppress", "X-Autoreply", "X-Autorespond"} {
		if h.Get(k) != "" {
			return
		}
	}
	if !a.store.AutoReplyDue(ar, in.MailFrom) {
		return
	}

	replySubject := ar.Subject
	if replySubject == "" {
		replySubject = "自动回复: " + subject
	}
	var hdr gomail.Header
	hdr.SetDate(time.Now())
	hdr.SetAddressList("From", []*gomail.Address{{Address: strings.ToLower(rcpt)}})
	hdr.SetAddressList("To", []*gomail.Address{{Address: in.MailFrom}})
	hdr.SetSubject(replySubject)
	hdr.Set("Message-Id", "<"+randomToken(16)+"@"+a.Hostname()+">")
	if msgID != "" {
		hdr.Set("In-Reply-To", "<"+msgID+">")
		hdr.Set("References", "<"+msgID+">")
	}
	hdr.Set("Auto-Submitted", "auto-replied")
	hdr.Set("X-Auto-Response-Suppress", "All")
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	var buf bytes.Buffer
	w, err := gomail.CreateSingleInlineWriter(&buf, hdr)
	if err != nil {
		log.Printf("自动回复生成失败: %v", err)
		return
	}
	io.WriteString(w, ar.Body)
	w.Close()
	// Null envelope sender, so that a bounce of the auto-reply can never loop.
	if err := a.Submit(ctx, "", []string{in.MailFrom}, buf.Bytes(), strings.ToLower(rcpt)); err != nil {
		log.Printf("自动回复发送失败: %v", err)
	}
}

// Submit signs an outgoing message and hands it to local delivery or the outbound queue.
// signAs is the From address, which selects the DKIM key.
func (a *App) Submit(ctx context.Context, envFrom string, rcpts []string, raw []byte, signAs string) error {
	if res, _ := a.store.Resolve(signAs); res != nil {
		if signed, err := dkimSign(raw, res.Domain); err == nil {
			raw = signed
		} else {
			log.Printf("DKIM 签名失败: %v", err)
		}
	}
	var local, remote []string
	for _, r := range rcpts {
		if _, addr := parseOneAddr(r); addr != "" {
			r = addr
		}
		if res, _ := a.store.Resolve(r); res != nil {
			local = append(local, r)
		} else {
			remote = append(remote, r)
		}
	}
	if len(remote) > 0 {
		blob, err := a.store.PutBlob(raw)
		if err != nil {
			return err
		}
		for _, r := range remote {
			if err := a.store.Enqueue(envFrom, r, blob); err != nil {
				return err
			}
		}
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
	if len(local) > 0 {
		return a.Deliver(ctx, &Inbound{MailFrom: envFrom, Rcpts: local, Raw: raw, Local: true})
	}
	return nil
}

// parseAddrList parses a user-typed recipient list.
func parseAddrList(v string) ([]*mail.Address, error) {
	v = strings.TrimSpace(strings.NewReplacer("；", ",", ";", ",", "，", ",").Replace(v))
	v = strings.Trim(v, ", ")
	if v == "" {
		return nil, nil
	}
	return mail.ParseAddressList(v)
}
