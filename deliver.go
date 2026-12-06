package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"

	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-smtp"
)

// Categories the classifier can assign. Their order is the order shown in the UI; Label
// is the message ID of the name shown for them.
var categories = []struct{ ID, Label, DefaultBox string }{
	{"personal", "category.personal", "INBOX"},
	{"notification", "category.notification", "INBOX"},
	{"newsletter", "category.newsletter", "INBOX"},
	{"promotion", "category.promotion", "Promotions"},
	{"spam", "category.spam", "Junk"},
	{"phishing", "category.phishing", "Junk"},
}

// categoryKey returns the message ID of a category's name, or "" if there is no such
// category.
func categoryKey(id string) string {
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
	Msg      *Spool
	Conn     connInfo // what was learned about the connection (external mail only)
	TLS      bool     // received over TLS
	Local    bool     // submitted by an authenticated local user; skip sender checks and classification
}

func smtpReject(msg string) error {
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: msg}
}

// Deliver files a message into the mailboxes of everyone who should receive it. A
// returned *smtp.SMTPError is a verdict on the message (reject it); any other error is
// a local failure (the sender should retry).
func (a *App) Deliver(ctx context.Context, in *Inbound) error {
	h, hdr, _, err := readHeaderFrom(in.Msg.Reader())
	if err != nil {
		if err == errHeaderTooLarge {
			return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "message header too large"}
		}
		return err
	}
	if !in.Local && len(h.Values("Received")) > 50 {
		return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 4, 6}, Message: "too many hops, possible mail loop"}
	}
	meta := headerMeta(h)
	content := parseContent(in.Msg.Reader())
	index := indexFromContent(h, content)

	authSummary, authHeader := "local", ""
	category, reason, override, spamSummary := "", "", "", ""
	verified := false
	if !in.Local {
		if p := a.store.blockedSender(in.MailFrom, meta.FromAddr); p != "" {
			return smtpReject("sender is blocked by this server")
		}
		chk := a.CheckAuth(ctx, in.RemoteIP, in.Helo, in.MailFrom, meta.FromAddr, in.Msg.Reader())
		verified = chk.Aligned
		authSummary, authHeader = chk.Summary(), chk.Header
		_, fromHost, _ := splitAddr(meta.FromAddr)
		own, _ := a.store.FindDomain(fromHost)
		set := a.spamSettings()
		v := a.scoreMessage(messageFacts{Conn: in.Conn, Helo: in.Helo, MailFrom: in.MailFrom, Auth: chk, Header: h, Content: content, OwnFrom: own != nil}, set)
		spamSummary = v.Summary()
		if v.Reject != "" {
			log.Printf("rejected from=%s ip=%s: %s [%s]", in.MailFrom, in.RemoteIP, v.Reject, spamSummary)
			return smtpReject(v.Reject)
		}
		switch {
		case v.Score >= set.JunkScore:
			category, reason = "spam", storedMsg("reason.spam_score", "score", fmt.Sprintf("%.1f", v.Score), "threshold", fmt.Sprintf("%.1f", set.JunkScore), "hits", hitList(v))
		case a.store.Get("ai_enabled") == "1":
			rules, _ := a.store.AIExceptions()
			if ex := senderException(rules, meta.FromAddr, chk.Aligned); ex != nil {
				// A trusted sender skips the model entirely.
				override, reason = ex.Mailbox, storedMsg("reason.sender_exception", "sender", ex.Value)
			} else {
				cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
				c, err := a.Classify(cctx, ClassifyInput{From: h.Get("From"), To: strings.Join(in.Rcpts, ", "), Subject: meta.Subject, Auth: authSummary, Text: content.PlainText()})
				cancel()
				if err != nil {
					log.Printf("AI classification failed, delivering as normal mail: %v", err)
				} else {
					category, reason = c.Category, c.Reason
					if c.Rule != nil {
						override = c.Rule.Mailbox
						reason = storedMsg("reason.ai_exception", "reason", c.Reason, "rule", c.Rule.Value)
					}
				}
			}
		}
	}
	target := a.mailboxFor(category)
	if override != "" {
		target = override
	}

	unlock := a.store.blobRef()
	defer unlock()
	blob, err := a.store.StoreSpool(in.Msg)
	if err != nil {
		return err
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
			fmt.Fprintf(&pre, "Received: from %s ([%s])\r\n\tby %s (Domailm) with ESMTP%s for <%s>;\r\n\t%s\r\n",
				sanitizeHeaderValue(in.Helo), in.RemoteIP, a.Hostname(), tlsWith(in), rcpt, time.Now().Format(time.RFC1123Z))
			fmt.Fprintf(&pre, "Authentication-Results: %s\r\n", authHeader)
			if spamSummary != "" {
				fmt.Fprintf(&pre, "X-Domailm-Spam: %s\r\n", spamSummary)
			}
		}
		if category != "" {
			fmt.Fprintf(&pre, "X-Domailm-Category: %s\r\n", category)
		}
		prefix := pre.String()
		header := append([]byte(prefix), hdr...)
		for _, uid := range res.Users {
			mb, err := a.store.EnsureMailbox(uid, target)
			if err != nil {
				return err
			}
			m := &Message{Size: int64(len(prefix)) + in.Msg.Size(), BlobID: blob, RcptTo: strings.ToLower(rcpt), MailFrom: in.MailFrom,
				FromAddr: meta.FromAddr, FromName: meta.FromName, Subject: meta.Subject, MessageID: meta.MessageID,
				SentDate: meta.SentDate, ToAddrs: meta.ToAddrs, HdrPrefix: prefix,
				Category: category, AIReason: reason, Auth: authSummary, Spam: spamSummary}
			if err := a.store.AddMessage(mb, NewMessage{Message: m, Header: header, Text: index}); err != nil {
				return err
			}
			if !in.Local {
				if err := a.store.RecordAddressSender(uid, rcpt, senderDomain(meta.FromAddr, in.MailFrom), verified, m.Date); err != nil {
					log.Printf("recording address sender: %v", err)
				}
			}
			a.imap.Notify(mb.ID)
			delivered++
		}
		if category != "spam" && category != "phishing" {
			a.maybeAutoReply(ctx, in, h, rcpt, meta.MessageID, meta.Subject)
		}
	}
	if delivered == 0 {
		return fmt.Errorf("no local recipient for %v", in.Rcpts)
	}
	return nil
}

func hitList(v spamVerdict) string {
	var parts []string
	for _, h := range v.Hits {
		if h.Score > 0 {
			parts = append(parts, h.Rule)
		}
	}
	return strings.Join(parts, ", ")
}

// tlsWith turns "with ESMTP" into "with ESMTPS" for mail received over TLS (RFC 3848).
func tlsWith(in *Inbound) string {
	if in.TLS {
		return "S"
	}
	return ""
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
		log.Printf("auto-reply: %v", err)
		return
	}
	io.WriteString(w, ar.Body)
	w.Close()
	// Null envelope sender, so that a bounce of the auto-reply can never loop.
	if err := a.SubmitBytes(ctx, "", []string{in.MailFrom}, buf.Bytes(), strings.ToLower(rcpt)); err != nil {
		log.Printf("auto-reply not sent: %v", err)
	}
}

// SubmitBytes is Submit for a message built in memory.
func (a *App) SubmitBytes(ctx context.Context, envFrom string, rcpts []string, raw []byte, signAs string) error {
	sp, err := a.store.SpoolBytes(raw)
	if err != nil {
		return err
	}
	defer sp.Close()
	return a.Submit(ctx, envFrom, rcpts, sp, signAs)
}

// Submit signs an outgoing message and hands it to local delivery or the outbound queue.
// signAs is the From address, which selects the DKIM key.
func (a *App) Submit(ctx context.Context, envFrom string, rcpts []string, msg *Spool, signAs string) error {
	if res, _ := a.store.Resolve(signAs); res != nil {
		signed, err := a.dkimSignSpool(msg, res.Domain)
		if err != nil {
			log.Printf("DKIM signing failed: %v", err)
		} else {
			defer signed.Close()
			msg = signed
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
		unlock := a.store.blobRef()
		blob, err := a.store.StoreSpool(msg)
		if err == nil {
			for _, r := range remote {
				if err = a.store.Enqueue(envFrom, r, blob); err != nil {
					break
				}
			}
		}
		unlock()
		if err != nil {
			return err
		}
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
	if len(local) > 0 {
		return a.Deliver(ctx, &Inbound{MailFrom: envFrom, Rcpts: local, Msg: msg, Local: true})
	}
	return nil
}

// dkimSignSpool signs a spooled message without loading it into memory.
func (a *App) dkimSignSpool(msg *Spool, d *Domain) (*Spool, error) {
	key, err := parseDKIMKey(d.DKIMKeyPEM)
	if err != nil {
		return nil, err
	}
	signer, err := dkim.NewSigner(dkimOptions(d, key))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(signer, msg.Reader()); err != nil {
		signer.Close()
		return nil, err
	}
	if err := signer.Close(); err != nil {
		return nil, err
	}
	return a.store.NewSpool(io.MultiReader(strings.NewReader(signer.Signature()), msg.Reader()), 0)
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
