package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"net/textproto"
	"sort"
	"strings"
	"sync"
	"time"
)

// Delays between delivery attempts; after the last one the message bounces.
var retryDelays = []time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour,
	2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 12 * time.Hour, 24 * time.Hour}

func (a *App) runQueue(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	var inflight sync.Map
	sem := make(chan struct{}, 8)
	for {
		due, err := a.store.DueOutbound()
		if err != nil {
			log.Printf("读取发信队列失败: %v", err)
		}
		for _, o := range due {
			if _, busy := inflight.LoadOrStore(o.ID, true); busy {
				continue
			}
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; inflight.Delete(o.ID) }()
				a.attempt(ctx, o)
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.wake:
		}
	}
}

type permanentError struct{ error }

func (a *App) attempt(ctx context.Context, o *Outbound) {
	raw, err := a.store.GetBlob(o.BlobID)
	if err != nil {
		a.store.FinishOutbound(o, "failed", "邮件内容丢失: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	err = a.sendRemote(ctx, o.MailFrom, o.RcptTo, raw)
	if err == nil {
		log.Printf("已投递 rcpt=%s", o.RcptTo)
		a.store.FinishOutbound(o, "sent", "")
		return
	}
	var perm permanentError
	if errors.As(err, &perm) || o.Attempts >= len(retryDelays) {
		log.Printf("投递失败（不再重试） rcpt=%s: %v", o.RcptTo, err)
		a.bounce(ctx, o, raw, err)
		a.store.FinishOutbound(o, "failed", err.Error())
		return
	}
	log.Printf("投递暂时失败，稍后重试 rcpt=%s: %v", o.RcptTo, err)
	a.store.RetryOutbound(o, time.Now().Add(retryDelays[o.Attempts]), err.Error())
}

// sendRemote delivers one message to one recipient, through the configured relay
// if there is one, otherwise directly to the recipient domain's MX hosts.
func (a *App) sendRemote(ctx context.Context, from, rcpt string, raw []byte) error {
	if relay := a.store.Get("relay_host"); relay != "" {
		host, _, err := net.SplitHostPort(relay)
		if err != nil {
			host, relay = relay, relay+":587"
		}
		var auth smtp.Auth
		if user := a.store.Get("relay_user"); user != "" {
			auth = smtp.PlainAuth("", user, a.store.Get("relay_pass"), host)
		}
		return a.smtpSend(ctx, relay, host, auth, true, from, rcpt, raw)
	}

	_, domain, ok := splitAddr(rcpt)
	if !ok {
		return permanentError{fmt.Errorf("收件地址无效: %s", rcpt)}
	}
	res := a.resolver()
	mxs, err := res.LookupMX(ctx, domain)
	var hosts []string
	switch {
	case err != nil && notFound(err):
		if _, aerr := res.LookupIPAddr(ctx, domain); aerr != nil {
			if notFound(aerr) {
				return permanentError{fmt.Errorf("域名 %s 不存在或没有邮件服务器", domain)}
			}
			return aerr
		}
		hosts = []string{domain}
	case err != nil:
		return fmt.Errorf("查询 %s 的 MX 失败: %w", domain, err)
	default:
		sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
		for _, mx := range mxs {
			if h := strings.TrimSuffix(mx.Host, "."); h != "" {
				hosts = append(hosts, h)
			}
		}
		if len(hosts) == 0 {
			return permanentError{fmt.Errorf("域名 %s 声明不接收邮件", domain)}
		}
	}

	var lastErr error
	for _, h := range hosts {
		err := a.smtpSend(ctx, net.JoinHostPort(h, a.cfg.OutboundPort), h, nil, false, from, rcpt, raw)
		if err == nil {
			return nil
		}
		lastErr = err
		var perm permanentError
		if errors.As(err, &perm) {
			return err
		}
	}
	return lastErr
}

func classifySMTPError(stage string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		return permanentError{fmt.Errorf("%s 被拒绝: %d %s", stage, te.Code, te.Msg)}
	}
	return fmt.Errorf("%s: %w", stage, err)
}

func (a *App) smtpSend(ctx context.Context, addr, host string, auth smtp.Auth, verifyTLS bool, from, rcpt string, raw []byte) error {
	conn, err := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(8 * time.Minute))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return classifySMTPError("连接", err)
	}
	defer c.Close()
	if err := c.Hello(a.Hostname()); err != nil {
		return classifySMTPError("EHLO", err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		// Direct MX delivery uses opportunistic TLS: encryption without certificate
		// verification still beats plaintext. A relay we log in to must verify.
		if err := c.StartTLS(&tls.Config{ServerName: host, InsecureSkipVerify: !verifyTLS}); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	} else if auth != nil {
		return permanentError{errors.New("中继服务器不支持 STARTTLS，拒绝明文发送密码")}
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return classifySMTPError("中继登录", err)
		}
	}
	if err := c.Mail(from); err != nil {
		return classifySMTPError("MAIL FROM", err)
	}
	if err := c.Rcpt(rcpt); err != nil {
		return classifySMTPError("RCPT TO", err)
	}
	w, err := c.Data()
	if err != nil {
		return classifySMTPError("DATA", err)
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return classifySMTPError("DATA", err)
	}
	c.Quit()
	return nil
}

// bounce tells the local sender that a message could not be delivered.
func (a *App) bounce(ctx context.Context, o *Outbound, raw []byte, cause error) {
	if o.MailFrom == "" {
		return // never bounce a bounce or an auto-reply
	}
	if res, _ := a.store.Resolve(o.MailFrom); res == nil {
		return
	}
	h, _ := readHeader(raw)
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: Mail Delivery System <MAILER-DAEMON@%s>\r\n", a.Hostname())
	fmt.Fprintf(&b, "To: <%s>\r\n", o.MailFrom)
	fmt.Fprintf(&b, "Subject: =?utf-8?b?6YKu5Lu25oqV6YCS5aSx6LSl?= (Undelivered Mail)\r\n")
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-Id: <%s@%s>\r\n", randomToken(16), a.Hostname())
	fmt.Fprintf(&b, "Auto-Submitted: auto-replied\r\n")
	if id := h.Get("Message-Id"); id != "" {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", id, id)
	}
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	fmt.Fprintf(&b, "你发给 %s 的邮件没有送达。\r\n\r\n", o.RcptTo)
	fmt.Fprintf(&b, "原因：%s\r\n\r\n", cause)
	fmt.Fprintf(&b, "原邮件主题：%s\r\n原邮件时间：%s\r\n", decodeHeader(h.Get("Subject")), h.Get("Date"))
	err := a.Deliver(ctx, &Inbound{MailFrom: "", Rcpts: []string{o.MailFrom}, Raw: b.Bytes(), Local: true})
	if err != nil {
		log.Printf("退信通知投递失败: %v", err)
	}
}
