package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

const maxMessageBytes = 50 << 20

func smtpErr(code int, enh [3]int, msg string) error {
	return &smtp.SMTPError{Code: code, EnhancedCode: smtp.EnhancedCode(enh), Message: msg}
}

func remoteIP(c net.Conn) net.IP {
	if t, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return t.IP
	}
	return nil
}

func (a *App) startSMTP(errc chan<- error) {
	newServer := func(be smtp.Backend) *smtp.Server {
		s := smtp.NewServer(be)
		s.Domain = a.Hostname()
		s.MaxMessageBytes = maxMessageBytes
		s.MaxRecipients = 100
		s.ReadTimeout = 5 * time.Minute
		s.WriteTimeout = 5 * time.Minute
		s.TLSConfig = a.tls.Config()
		s.EnableSMTPUTF8 = true
		return s
	}

	mx := newServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		return &mxSession{app: a, conn: c}, nil
	}))
	mx.Addr = a.cfg.SMTPAddr
	go func() { errc <- fmt.Errorf("SMTP %s: %w", mx.Addr, mx.ListenAndServe()) }()

	subBackend := smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		return &subSession{app: a, conn: c}, nil
	})
	sub := newServer(subBackend)
	sub.Addr = a.cfg.SubmissionAddr
	go func() { errc <- fmt.Errorf("submission %s: %w", sub.Addr, sub.ListenAndServe()) }()

	subTLS := newServer(subBackend)
	subTLS.Addr = a.cfg.SMTPSAddr
	go func() { errc <- fmt.Errorf("SMTPS %s: %w", subTLS.Addr, subTLS.ListenAndServeTLS()) }()
}

// ---------- port 25: mail from the internet ----------

type mxSession struct {
	app   *App
	conn  *smtp.Conn
	from  string
	rcpts []string
}

func (s *mxSession) Reset()        { s.from, s.rcpts = "", nil }
func (s *mxSession) Logout() error { return nil }

func (s *mxSession) Mail(from string, _ *smtp.MailOptions) error {
	s.from = from
	return nil
}

func (s *mxSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	res, err := s.app.store.Resolve(to)
	if err != nil {
		return smtpErr(451, [3]int{4, 3, 0}, "temporary failure")
	}
	if res == nil {
		return smtpErr(550, [3]int{5, 7, 1}, "relay not permitted")
	}
	s.rcpts = append(s.rcpts, to)
	return nil
}

func (s *mxSession) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if bytes.Count(raw[:min(len(raw), 64<<10)], []byte("\nReceived:")) > 50 {
		return smtpErr(554, [3]int{5, 4, 6}, "too many hops")
	}
	in := &Inbound{RemoteIP: remoteIP(s.conn.Conn()), Helo: s.conn.Hostname(), MailFrom: s.from, Rcpts: s.rcpts, Raw: raw}
	if err := s.app.Deliver(context.Background(), in); err != nil {
		log.Printf("投递失败 from=%s rcpt=%v: %v", s.from, s.rcpts, err)
		return smtpErr(451, [3]int{4, 3, 0}, "temporary delivery failure")
	}
	log.Printf("收信 from=%s rcpt=%v size=%d", s.from, s.rcpts, len(raw))
	return nil
}

// ---------- ports 587/465: mail clients sending with an app password ----------

type subSession struct {
	app   *App
	conn  *smtp.Conn
	user  *User
	from  string
	rcpts []string
}

func (s *subSession) Reset()        { s.from, s.rcpts = "", nil }
func (s *subSession) Logout() error { return nil }

func (s *subSession) AuthMechanisms() []string { return []string{sasl.Plain, sasl.Login} }

func (s *subSession) login(username, password string) error {
	ip := remoteIP(s.conn.Conn()).String()
	if !s.app.limiter.Allow(ip) {
		return smtpErr(454, [3]int{4, 7, 0}, "too many failed logins, try again later")
	}
	u, err := s.app.store.AuthAppPassword(username, password)
	if err != nil {
		return smtpErr(454, [3]int{4, 7, 0}, "temporary authentication failure")
	}
	if u == nil {
		s.app.limiter.Fail(ip)
		return smtp.ErrAuthFailed
	}
	s.user = u
	return nil
}

func (s *subSession) Auth(mech string) (sasl.Server, error) {
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(_, username, password string) error { return s.login(username, password) }), nil
	case sasl.Login:
		return &loginServer{auth: s.login}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

// loginServer implements the legacy AUTH LOGIN mechanism that some clients still need.
type loginServer struct {
	auth     func(username, password string) error
	step     int
	username string
}

func (l *loginServer) Next(resp []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		l.step = 1
		if resp == nil {
			return []byte("Username:"), false, nil
		}
		fallthrough
	case 1:
		l.username = string(resp)
		l.step = 2
		return []byte("Password:"), false, nil
	default:
		return nil, true, l.auth(l.username, string(resp))
	}
}

func (s *subSession) Mail(from string, _ *smtp.MailOptions) error {
	if s.user == nil {
		return smtp.ErrAuthRequired
	}
	if from == "" || !s.app.store.CanSendAs(s.user, from) {
		return smtpErr(550, [3]int{5, 7, 1}, "you are not allowed to send as "+from)
	}
	s.from = from
	return nil
}

func (s *subSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.user == nil {
		return smtp.ErrAuthRequired
	}
	if _, _, ok := splitAddr(to); !ok {
		return smtpErr(553, [3]int{5, 1, 3}, "bad recipient address")
	}
	s.rcpts = append(s.rcpts, to)
	return nil
}

func (s *subSession) Data(r io.Reader) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if err := s.app.SubmitFromUser(context.Background(), s.user, s.from, s.rcpts, raw, true); err != nil {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			return err
		}
		log.Printf("发信失败 user=%s: %v", s.user.Username, err)
		return smtpErr(451, [3]int{4, 3, 0}, "temporary failure")
	}
	return nil
}

// SubmitFromUser checks and completes a message written by a user, then sends it.
//
// When rewriteReply is set and the message answers a mail the user received at another
// of their addresses, the From address is switched to that address, so replies always
// come from the address the correspondent wrote to, even when the mail client only
// knows the account's default address.
func (a *App) SubmitFromUser(ctx context.Context, u *User, envFrom string, rcpts []string, raw []byte, rewriteReply bool) error {
	br := bufio.NewReader(bytes.NewReader(raw))
	h, err := textproto.ReadHeader(br)
	if err != nil {
		return smtpErr(554, [3]int{5, 6, 0}, "malformed message header")
	}
	body, _ := io.ReadAll(br)

	fromName, fromAddr := parseOneAddr(decodeHeader(h.Get("From")))
	if fromAddr == "" {
		return smtpErr(554, [3]int{5, 6, 0}, "message has no valid From header")
	}
	if !a.store.CanSendAs(u, fromAddr) {
		return smtpErr(550, [3]int{5, 7, 1}, "you are not allowed to send as "+fromAddr)
	}

	if rewriteReply && u.RewriteReplyFrom && strings.EqualFold(fromAddr, u.DefaultAddress) {
		ref := cleanMsgID(h.Get("In-Reply-To"))
		if ref == "" {
			if refs := strings.Fields(h.Get("References")); len(refs) > 0 {
				ref = cleanMsgID(refs[len(refs)-1])
			}
		}
		if ref != "" {
			if to := a.store.DeliveredAddress(u.ID, ref); to != "" && !strings.EqualFold(to, fromAddr) && a.store.CanSendAs(u, to) {
				h.Set("From", (&mail.Address{Name: fromName, Address: to}).String())
				fromAddr, envFrom = to, to
			}
		}
	}

	h.Del("Bcc")
	if h.Get("Date") == "" {
		h.Set("Date", time.Now().Format(time.RFC1123Z))
	}
	if h.Get("Message-Id") == "" {
		h.Set("Message-Id", "<"+randomToken(16)+"@"+a.Hostname()+">")
	}
	// The client's IP is deliberately left out of the trace header.
	h.Add("Received", fmt.Sprintf("by %s (Domailm) with ESMTPSA; %s", a.Hostname(), time.Now().Format(time.RFC1123Z)))

	var out bytes.Buffer
	if err := textproto.WriteHeader(&out, h); err != nil {
		return err
	}
	out.Write(body)
	if err := a.Submit(ctx, envFrom, rcpts, out.Bytes(), fromAddr); err != nil {
		return err
	}
	log.Printf("发信 user=%s from=%s rcpt=%v", u.Username, fromAddr, rcpts)
	return nil
}

// ---------- login throttling ----------

// authLimiter blocks an IP for a while after repeated failed logins.
type authLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

func newAuthLimiter() *authLimiter { return &authLimiter{fails: map[string][]time.Time{}} }

const (
	limiterWindow = 10 * time.Minute
	limiterMax    = 10
)

func (l *authLimiter) recent(ip string) []time.Time {
	cut := time.Now().Add(-limiterWindow)
	keep := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.fails, ip)
	} else {
		l.fails[ip] = keep
	}
	return keep
}

func (l *authLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(ip)) < limiterMax
}

func (l *authLimiter) Fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[ip] = append(l.recent(ip), time.Now())
}
