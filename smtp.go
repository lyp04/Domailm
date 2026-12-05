package main

import (
	"bytes"
	"context"
	"crypto/tls"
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

func smtpErr(code int, enh [3]int, msg string) error {
	return &smtp.SMTPError{Code: code, EnhancedCode: smtp.EnhancedCode(enh), Message: msg}
}

func remoteIP(c net.Conn) net.IP { return addrIP(c.RemoteAddr()) }

// Disk space below which new mail is deferred (4xx) rather than accepted and lost.
const minFreeDisk = 512 << 20

func (a *App) startSMTP(errc chan<- error) {
	newServer := func(be smtp.Backend) *smtp.Server {
		s := smtp.NewServer(be)
		s.Domain = a.Hostname()
		s.MaxMessageBytes = a.cfg.MaxMessageBytes
		s.MaxRecipients = 100
		s.ReadTimeout = 5 * time.Minute
		s.WriteTimeout = 5 * time.Minute
		s.TLSConfig = a.tls.Config()
		s.EnableSMTPUTF8 = true
		s.ErrorLog = log.New(io.Discard, "", 0)
		return s
	}
	smtpLimits := func(perIP, global int) listenerLimits {
		return listenerLimits{perIP: perIP, global: global,
			tooMany: "421 4.7.0 " + a.Hostname() + " too many connections from your address, try again later\r\n",
			banned:  "554 5.7.1 " + a.Hostname() + " access denied\r\n"}
	}
	serve := func(name, addr string, srv *smtp.Server, lim listenerLimits, implicitTLS bool) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errc <- fmt.Errorf("%s %s: %w", name, addr, err)
			return
		}
		ln = a.guard.Listener(ln, lim)
		if implicitTLS {
			ln = tls.NewListener(ln, srv.TLSConfig)
		}
		go func() { errc <- fmt.Errorf("%s %s: %w", name, addr, srv.Serve(ln)) }()
	}

	mx := newServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		ip := remoteIP(c.Conn())
		return &mxSession{app: a, conn: c, ip: ip, check: a.startConnCheck(ip)}, nil
	}))
	serve("SMTP", a.cfg.SMTPAddr, mx, smtpLimits(10, 500), false)

	sub := smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		return &subSession{app: a, conn: c, ip: remoteIP(c.Conn())}, nil
	})
	serve("submission", a.cfg.SubmissionAddr, newServer(sub), smtpLimits(10, 200), false)
	serve("SMTPS", a.cfg.SMTPSAddr, newServer(sub), smtpLimits(10, 200), true)
}

// ---------- port 25: mail from the internet ----------

type mxSession struct {
	app   *App
	conn  *smtp.Conn
	ip    net.IP
	check *connCheck

	connChecked bool
	connReject  error

	from  string
	rcpts []string
}

func (s *mxSession) Reset()        { s.from, s.rcpts = "", nil }
func (s *mxSession) Logout() error { return nil }

func (s *mxSession) Mail(from string, opts *smtp.MailOptions) error {
	if banned, _ := s.app.guard.Banned(s.ip); banned {
		return smtpErr(554, [3]int{5, 7, 1}, "access denied")
	}
	if opts != nil && opts.Size > s.app.cfg.MaxMessageBytes {
		return smtpErr(552, [3]int{5, 3, 4}, fmt.Sprintf("message too large: this server accepts up to %d bytes", s.app.cfg.MaxMessageBytes))
	}
	if from != "" {
		if _, _, ok := splitAddr(from); !ok {
			s.app.guard.Offense(s.ip, "proto")
			return smtpErr(553, [3]int{5, 1, 7}, "bad sender address")
		}
	}
	s.from = from
	return nil
}

// connVerdict decides, once per connection, whether the client may deliver at all.
func (s *mxSession) connVerdict() error {
	if s.connChecked {
		return s.connReject
	}
	s.connChecked = true
	info := s.check.wait()
	set := s.app.spamSettings()
	switch {
	case len(info.Listed) > 0 && set.DNSBLReject:
		log.Printf("rejected ip=%s: listed on %s", s.ip, strings.Join(info.Listed, ", "))
		s.connReject = smtpErr(554, [3]int{5, 7, 1}, fmt.Sprintf("service unavailable; client host [%s] blocked using %s", s.ip, info.Listed[0]))
	case set.RejectNoRDNS && info.PTR == "" && !s.app.guard.Allowed(s.ip):
		s.connReject = smtpErr(550, [3]int{5, 7, 25}, fmt.Sprintf("client host [%s] has no reverse DNS", s.ip))
	}
	return s.connReject
}

func (s *mxSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if err := s.connVerdict(); err != nil {
		return err
	}
	res, err := s.app.store.Resolve(to)
	if err != nil {
		return smtpErr(451, [3]int{4, 3, 0}, "temporary failure")
	}
	if res == nil {
		_, host, ok := splitAddr(to)
		if d, _ := s.app.store.FindDomain(host); ok && d != nil {
			s.app.guard.Offense(s.ip, "rcpt")
			return smtpErr(550, [3]int{5, 1, 1}, "no such user here")
		}
		s.app.guard.Offense(s.ip, "relay")
		return smtpErr(554, [3]int{5, 7, 1}, "relay access denied")
	}
	if s.app.spamSettings().Greylist && !s.app.guard.Allowed(s.ip) && s.app.store.greylisted(s.ip, s.from, to, time.Now()) {
		return smtpErr(451, [3]int{4, 7, 1}, "greylisted, please try again in a few minutes")
	}
	s.rcpts = append(s.rcpts, to)
	return nil
}

func (s *mxSession) Data(r io.Reader) error {
	if free, ok := diskFree(s.app.cfg.DataDir); ok && free < minFreeDisk {
		log.Printf("deferring mail: only %d MB free in %s", free>>20, s.app.cfg.DataDir)
		return smtpErr(452, [3]int{4, 3, 1}, "insufficient system storage, try again later")
	}
	sp, err := s.app.store.NewSpool(r, s.app.cfg.MaxMessageBytes)
	if err != nil {
		return spoolError(s.ip, err)
	}
	defer sp.Close()
	_, isTLS := s.conn.TLSConnectionState()
	in := &Inbound{RemoteIP: s.ip, Helo: s.conn.Hostname(), MailFrom: s.from, Rcpts: s.rcpts, Msg: sp, Conn: s.check.wait(), TLS: isTLS}
	if err := s.app.Deliver(context.Background(), in); err != nil {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			if se.Code >= 500 {
				s.app.guard.Offense(s.ip, "spam")
			}
			return err
		}
		log.Printf("delivery failed from=%s rcpt=%v: %v", s.from, s.rcpts, err)
		return smtpErr(451, [3]int{4, 3, 0}, "temporary delivery failure")
	}
	log.Printf("received from=%s ip=%s rcpt=%v size=%d", s.from, s.ip, s.rcpts, sp.Size())
	return nil
}

// spoolError turns a failure while receiving DATA into the right SMTP reply: permanent
// for what the client did wrong, temporary for our own trouble.
func spoolError(ip net.IP, err error) error {
	var se *smtp.SMTPError
	switch {
	case errors.As(err, &se):
		return err
	case errors.Is(err, errTooLarge):
		return smtp.ErrDataTooLarge
	case errors.Is(err, smtp.ErrTooLongLine):
		return smtpErr(500, [3]int{5, 5, 2}, "line too long: lines are limited to 1000 characters (RFC 5321)")
	}
	log.Printf("spooling from %s: %v", ip, err)
	return smtpErr(451, [3]int{4, 3, 0}, "temporary failure")
}

// ---------- ports 587/465: mail clients sending with an app password ----------

type subSession struct {
	app   *App
	conn  *smtp.Conn
	ip    net.IP
	user  *User
	from  string
	rcpts []string
}

func (s *subSession) Reset()        { s.from, s.rcpts = "", nil }
func (s *subSession) Logout() error { return nil }

func (s *subSession) AuthMechanisms() []string { return []string{sasl.Plain, sasl.Login} }

func (s *subSession) login(username, password string) error {
	if banned, _ := s.app.guard.Banned(s.ip); banned {
		return smtpErr(454, [3]int{4, 7, 0}, "too many failed logins, try again later")
	}
	u, err := s.app.store.AuthAppPassword(username, password)
	if err != nil {
		return smtpErr(454, [3]int{4, 7, 0}, "temporary authentication failure")
	}
	if u == nil {
		s.app.guard.Offense(s.ip, "auth")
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

func (s *subSession) Mail(from string, opts *smtp.MailOptions) error {
	if s.user == nil {
		return smtp.ErrAuthRequired
	}
	if opts != nil && opts.Size > s.app.cfg.MaxMessageBytes {
		return smtpErr(552, [3]int{5, 3, 4}, "message too large")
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
	sp, err := s.app.store.NewSpool(r, s.app.cfg.MaxMessageBytes)
	if err != nil {
		return spoolError(s.ip, err)
	}
	defer sp.Close()
	out, err := s.app.SubmitFromUser(context.Background(), s.user, s.from, s.rcpts, sp, true)
	if err != nil {
		var se *smtp.SMTPError
		if errors.As(err, &se) {
			return err
		}
		log.Printf("send failed user=%s: %v", s.user.Username, err)
		return smtpErr(451, [3]int{4, 3, 0}, "temporary failure")
	}
	out.Close()
	return nil
}

// SubmitFromUser checks and completes a message written by a user, then sends it. It
// returns the message as sent (before DKIM signing), which the caller must Close.
//
// When rewriteReply is set and the message answers a mail the user received at another
// of their addresses, the From address is switched to that address, so replies always
// come from the address the correspondent wrote to, even when the mail client only
// knows the account's default address.
func (a *App) SubmitFromUser(ctx context.Context, u *User, envFrom string, rcpts []string, msg *Spool, rewriteReply bool) (*Spool, error) {
	h, _, body, err := readHeaderFrom(msg.Reader())
	if err != nil {
		return nil, smtpErr(554, [3]int{5, 6, 0}, "malformed message header")
	}
	fromName, fromAddr := parseOneAddr(decodeHeader(h.Get("From")))
	if fromAddr == "" {
		return nil, smtpErr(554, [3]int{5, 6, 0}, "message has no valid From header")
	}
	if !a.store.CanSendAs(u, fromAddr) {
		return nil, smtpErr(550, [3]int{5, 7, 1}, "you are not allowed to send as "+fromAddr)
	}
	if !a.sendLimit.allow(u.ID, len(rcpts), a.sendLimitPerHour()) {
		log.Printf("send rate limit hit user=%s", u.Username)
		return nil, smtpErr(450, [3]int{4, 7, 1}, "sending rate limit exceeded, try again later")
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

	var hb bytes.Buffer
	if err := textproto.WriteHeader(&hb, h); err != nil {
		return nil, err
	}
	out, err := a.store.NewSpool(io.MultiReader(&hb, body), 0)
	if err != nil {
		return nil, err
	}
	if err := a.Submit(ctx, envFrom, rcpts, out, fromAddr); err != nil {
		out.Close()
		return nil, err
	}
	log.Printf("sent user=%s from=%s rcpt=%v", u.Username, fromAddr, rcpts)
	return out, nil
}

// ---------- per-user sending limit ----------

// A stolen app password is typically used to send spam as fast as possible, which gets
// the server's IP blocklisted for everyone. A per-user cap on recipients per hour limits
// the damage; the default is far above what a person sends.
type sendLimiter struct {
	mu   sync.Mutex
	sent map[int64][]sendEvent
}

type sendEvent struct {
	at time.Time
	n  int
}

func (l *sendLimiter) allow(userID int64, n, perHour int) bool {
	if perHour <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sent == nil {
		l.sent = map[int64][]sendEvent{}
	}
	cut := time.Now().Add(-time.Hour)
	keep := l.sent[userID][:0]
	total := 0
	for _, e := range l.sent[userID] {
		if e.at.After(cut) {
			keep = append(keep, e)
			total += e.n
		}
	}
	if total+n > perHour {
		l.sent[userID] = keep
		return false
	}
	l.sent[userID] = append(keep, sendEvent{time.Now(), n})
	return true
}

func (a *App) sendLimitPerHour() int {
	var n int
	if _, err := fmt.Sscan(a.store.GetDefault("send_limit_per_hour", "500"), &n); err != nil {
		return 500
	}
	return n
}
