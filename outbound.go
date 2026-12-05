package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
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
			log.Printf("outbound queue: %v", err)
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

func (e permanentError) Unwrap() error { return e.error }

// outMsg is a queued message, opened afresh for each delivery attempt.
type outMsg struct {
	from, rcpt string
	size       int64
	open       func() (io.ReadCloser, error)
}

func (a *App) attempt(ctx context.Context, o *Outbound) {
	msg := outMsg{from: o.MailFrom, rcpt: o.RcptTo, open: func() (io.ReadCloser, error) { return a.store.OpenBlob(o.BlobID) }}
	if ok, err := a.store.blobs.Exists(ctx, o.BlobID); err == nil && !ok {
		a.store.FinishOutbound(o, "failed", "message file is missing", "")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	tlsInfo, err := a.sendRemote(ctx, msg)
	if err == nil {
		log.Printf("delivered to %s (%s)", o.RcptTo, tlsInfo)
		a.store.FinishOutbound(o, "sent", "", tlsInfo)
		return
	}
	var perm permanentError
	if errors.As(err, &perm) || o.Attempts >= len(retryDelays) {
		log.Printf("delivery to %s failed permanently: %v", o.RcptTo, err)
		a.bounce(ctx, o, err)
		a.store.FinishOutbound(o, "failed", err.Error(), tlsInfo)
		return
	}
	log.Printf("delivery to %s deferred: %v", o.RcptTo, err)
	a.store.RetryOutbound(o, time.Now().Add(retryDelays[o.Attempts]), err.Error(), tlsInfo)
}

// ---------- policy ----------

// Outbound TLS policy (setting "outbound_tls"):
//
//	opportunistic  encrypt whenever the receiver offers STARTTLS, verify the certificate
//	               when it can, and still deliver to receivers that cannot be verified or
//	               do not offer TLS at all - unless the receiving domain publishes
//	               MTA-STS (enforce) or DANE, in which case verification is mandatory.
//	require        never send in plaintext; verify as above.
//	verify         never send unless the certificate verifies (WebPKI or DANE).
//
// MTA-STS (RFC 8461) and DANE (RFC 7672) are always honoured unless turned off with
// outbound_mta_sts=off / outbound_dane=off.
func (a *App) outboundTLSMode() string {
	switch m := a.store.GetDefault("outbound_tls", "opportunistic"); m {
	case "require", "verify":
		return m
	}
	return "opportunistic"
}

// tlsNeed is what one connection must achieve.
type tlsNeed struct {
	tls    bool         // STARTTLS is mandatory
	pkix   bool         // the certificate must verify against public CAs for the host name
	dane   []tlsaRecord // the certificate must match one of these (takes precedence)
	reason string       // why, for error messages ("MTA-STS", "DANE", "policy")
	sts    *stsPolicy   // MTA-STS policy in testing mode, to report violations
}

// tlsResult says how a connection was protected.
type tlsResult struct {
	version   uint16
	verified  bool
	method    string // "DANE", "MTA-STS", "" (plain WebPKI)
	verifyErr error
}

func (r *tlsResult) String() string {
	if r == nil || r.version == 0 {
		return "no TLS"
	}
	v := tls.VersionName(r.version)
	v = strings.Replace(v, "TLS 1.", "TLS1.", 1)
	switch {
	case r.verified && r.method != "":
		return v + " verified (" + r.method + ")"
	case r.verified:
		return v + " verified"
	}
	return v + " unverified"
}

// ---------- delivery ----------

// sendRemote delivers one message to one recipient, through the configured relay if
// there is one, otherwise directly to the recipient domain's MX hosts. It returns how the
// successful (or last) connection was protected.
func (a *App) sendRemote(ctx context.Context, msg outMsg) (string, error) {
	if relay := a.store.Get("relay_host"); relay != "" {
		return a.sendRelay(ctx, relay, msg)
	}
	_, domain, ok := splitAddr(msg.rcpt)
	if !ok {
		return "", permanentError{fmt.Errorf("invalid recipient address: %s", msg.rcpt)}
	}
	domain = strings.ToLower(domain)

	hosts, mxSecure, err := a.lookupMX(ctx, domain)
	if err != nil {
		return "", err
	}

	mode := a.outboundTLSMode()
	var sts *stsPolicy
	if a.store.Get("outbound_mta_sts") != "off" {
		sts = a.mtaSTSPolicy(ctx, domain)
	}
	dane := mxSecure && a.daneResolver() != nil

	var lastErr error
	var lastTLS string
	tried := 0
	for _, h := range hosts {
		need := tlsNeed{tls: mode != "opportunistic", pkix: mode == "verify", reason: "outbound_tls=" + mode}
		if sts != nil {
			if !sts.matches(h) {
				if sts.Mode == "enforce" {
					lastErr = fmt.Errorf("%s is not listed in %s's MTA-STS policy", h, domain)
					continue
				}
				log.Printf("MTA-STS (testing) for %s: %s is not listed in the policy", domain, h)
			}
			switch sts.Mode {
			case "enforce":
				need.tls, need.pkix, need.reason = true, true, "MTA-STS"
			case "testing":
				need.sts = sts
			}
		}
		if dane {
			recs, err := a.lookupTLSA(ctx, h, 25)
			if err != nil {
				// A DNSSEC-signed domain whose TLSA lookup fails might be under attack;
				// waiting is safer than sending in the clear.
				lastErr = fmt.Errorf("DANE: TLSA lookup for %s failed: %w", h, err)
				continue
			}
			if len(recs) > 0 {
				need.tls, need.dane, need.reason = true, recs, "DANE"
			}
		}
		tried++
		res, err := a.smtpSend(ctx, net.JoinHostPort(h, a.cfg.OutboundPort), h, nil, need, msg)
		lastTLS = res.String()
		if err == nil {
			return lastTLS, nil
		}
		lastErr = err
		var perm permanentError
		if errors.As(err, &perm) {
			return lastTLS, err
		}
	}
	if tried == 0 && lastErr == nil {
		lastErr = fmt.Errorf("no usable mail server for %s", domain)
	}
	return lastTLS, lastErr
}

// lookupMX returns the hosts to try in order and whether the answer was DNSSEC-signed.
func (a *App) lookupMX(ctx context.Context, domain string) ([]string, bool, error) {
	var mxs []*net.MX
	secure := false
	var err error
	if r := a.daneResolver(); r != nil {
		mxs, secure, err = r.lookupMX(ctx, domain)
	} else {
		mxs, err = a.resolver().LookupMX(ctx, domain)
	}
	switch {
	case err != nil && notFound(err):
		// No MX: the domain itself is the mail server (RFC 5321 5.1), if it exists.
		if _, aerr := a.resolver().LookupIPAddr(ctx, domain); aerr != nil {
			if notFound(aerr) {
				return nil, false, permanentError{fmt.Errorf("domain %s does not exist or has no mail server", domain)}
			}
			return nil, false, aerr
		}
		return []string{domain}, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("MX lookup for %s: %w", domain, err)
	}
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	var hosts []string
	for _, mx := range mxs {
		if h := strings.ToLower(strings.TrimSuffix(mx.Host, ".")); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, false, permanentError{fmt.Errorf("domain %s does not accept mail (null MX)", domain)}
	}
	return hosts, secure, nil
}

// sendRelay delivers through a smarthost. The relay is a fixed, known server, so its
// certificate is always verified; only a relay on this machine may be plaintext.
func (a *App) sendRelay(ctx context.Context, relay string, msg outMsg) (string, error) {
	host, port, err := net.SplitHostPort(relay)
	if err != nil {
		host, port = relay, "587"
	}
	addr := net.JoinHostPort(host, port)
	var auth smtp.Auth
	if user := a.store.Get("relay_user"); user != "" {
		auth = smtp.PlainAuth("", user, a.store.Get("relay_pass"), host)
	}
	need := tlsNeed{tls: true, pkix: true, reason: "relay"}
	if isLoopbackHost(host) {
		need = tlsNeed{reason: "relay"}
	}
	if port == "465" {
		return a.smtpSendImplicitTLS(ctx, addr, host, auth, msg)
	}
	res, err := a.smtpSend(ctx, addr, host, auth, need, msg)
	return res.String(), err
}

func classifySMTPError(stage string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		return permanentError{fmt.Errorf("%s rejected: %d %s", stage, te.Code, te.Msg)}
	}
	return fmt.Errorf("%s: %w", stage, err)
}

func (a *App) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, Resolver: a.resolver()}
}

// tlsConfig builds a client configuration that records how the server authenticated
// and fails the handshake only when need says verification is mandatory.
func tlsConfig(host string, need tlsNeed, res *tlsResult) *tls.Config {
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection, so that a failure can be tolerated
		// (opportunistic TLS) or enforced (MTA-STS, DANE, policy) as needed.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			res.version = cs.Version
			if len(need.dane) > 0 {
				if err := verifyDANE(cs, need.dane, host); err != nil {
					return fmt.Errorf("DANE: %w", err)
				}
				res.verified, res.method = true, "DANE"
				return nil
			}
			if err := verifyPKIX(cs, host); err != nil {
				res.verifyErr = err
				if need.pkix {
					return fmt.Errorf("certificate of %s does not verify (required by %s): %w", host, need.reason, err)
				}
				if need.sts != nil {
					log.Printf("MTA-STS (testing): certificate of %s does not verify: %v", host, err)
				}
				return nil
			}
			res.verified = true
			if need.reason == "MTA-STS" {
				res.method = "MTA-STS"
			}
			return nil
		},
	}
}

func verifyPKIX(cs tls.ConnectionState, host string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	opts := x509.VerifyOptions{DNSName: host, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(opts)
	return err
}

// startTLSError is a STARTTLS that the server offered but that failed: its reply to the
// command, or the handshake.
type startTLSError struct{ error }

func (e startTLSError) Unwrap() error { return e.error }

// smtpSend delivers msg over one SMTP connection to addr, upgrading it with STARTTLS
// when the server offers it.
//
// When nothing requires TLS (opportunistic mode, RFC 7435) and STARTTLS fails, the
// message is sent again on a new connection without TLS, as other MTAs do: some old
// servers advertise STARTTLS but only speak TLS versions we no longer accept, and an
// attacker able to break the handshake could equally have hidden the STARTTLS offer.
// Without the fallback their mail would bounce. Mail that must be encrypted (policy,
// MTA-STS, DANE, a relay password) never falls back.
func (a *App) smtpSend(ctx context.Context, addr, host string, auth smtp.Auth, need tlsNeed, msg outMsg) (*tlsResult, error) {
	res, err := a.smtpSession(ctx, addr, host, auth, need, msg, true)
	var se startTLSError
	if err != nil && errors.As(err, &se) && !need.tls && auth == nil {
		log.Printf("%v; retrying without TLS", err)
		return a.smtpSession(ctx, addr, host, auth, need, msg, false)
	}
	return res, err
}

func (a *App) smtpSession(ctx context.Context, addr, host string, auth smtp.Auth, need tlsNeed, msg outMsg, startTLS bool) (*tlsResult, error) {
	res := &tlsResult{}
	conn, err := a.dialer().DialContext(ctx, "tcp", addr)
	if err != nil {
		return res, err
	}
	conn.SetDeadline(time.Now().Add(12 * time.Minute))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return res, classifySMTPError("greeting", err)
	}
	defer c.Close()
	if err := c.Hello(a.Hostname()); err != nil {
		return res, classifySMTPError("EHLO", err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok && startTLS {
		if err := c.StartTLS(tlsConfig(host, need, res)); err != nil {
			// A failed handshake leaves the connection unusable; smtpSend decides
			// whether to try again in plaintext, otherwise the next MX or the next
			// attempt gets another chance.
			res.version = 0
			return res, startTLSError{fmt.Errorf("STARTTLS with %s failed: %w", host, err)}
		}
	} else if need.tls {
		return res, fmt.Errorf("%s does not offer STARTTLS, which %s requires", host, need.reason)
	} else if auth != nil {
		return res, permanentError{errors.New("relay does not offer STARTTLS; refusing to send the password in plaintext")}
	}
	return res, a.transact(c, auth, msg)
}

func (a *App) smtpSendImplicitTLS(ctx context.Context, addr, host string, auth smtp.Auth, msg outMsg) (string, error) {
	res := &tlsResult{}
	d := &tls.Dialer{NetDialer: a.dialer(), Config: tlsConfig(host, tlsNeed{tls: true, pkix: true, reason: "relay"}, res)}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return res.String(), err
	}
	conn.SetDeadline(time.Now().Add(12 * time.Minute))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return res.String(), classifySMTPError("greeting", err)
	}
	defer c.Close()
	if err := c.Hello(a.Hostname()); err != nil {
		return res.String(), classifySMTPError("EHLO", err)
	}
	return res.String(), a.transact(c, auth, msg)
}

func (a *App) transact(c *smtp.Client, auth smtp.Auth, msg outMsg) error {
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return classifySMTPError("relay login", err)
		}
	}
	if err := c.Mail(msg.from); err != nil {
		return classifySMTPError("MAIL FROM", err)
	}
	if err := c.Rcpt(msg.rcpt); err != nil {
		return classifySMTPError("RCPT TO", err)
	}
	w, err := c.Data()
	if err != nil {
		return classifySMTPError("DATA", err)
	}
	r, err := msg.open()
	if err != nil {
		w.Close()
		return err
	}
	_, err = io.Copy(w, r)
	r.Close()
	if err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return classifySMTPError("DATA", err)
	}
	c.Quit()
	return nil
}

// bounce tells the local sender that a message could not be delivered.
func (a *App) bounce(ctx context.Context, o *Outbound, cause error) {
	if o.MailFrom == "" {
		return // never bounce a bounce or an auto-reply
	}
	if res, _ := a.store.Resolve(o.MailFrom); res == nil {
		return
	}
	var subject, date, msgID string
	if rc, err := a.store.OpenBlob(o.BlobID); err == nil {
		if h, _, _, err := readHeaderFrom(rc); err == nil {
			subject, date, msgID = decodeHeader(h.Get("Subject")), h.Get("Date"), h.Get("Message-Id")
		}
		rc.Close()
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: Mail Delivery System <MAILER-DAEMON@%s>\r\n", a.Hostname())
	fmt.Fprintf(&b, "To: <%s>\r\n", o.MailFrom)
	fmt.Fprintf(&b, "Subject: Undelivered Mail =?utf-8?b?6YKu5Lu25oqV6YCS5aSx6LSl?=\r\n")
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-Id: <%s@%s>\r\n", randomToken(16), a.Hostname())
	fmt.Fprintf(&b, "Auto-Submitted: auto-replied\r\n")
	if msgID = sanitizeHeaderValue(msgID); msgID != "" {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", msgID, msgID)
	}
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	fmt.Fprintf(&b, "Your message to %s could not be delivered.\r\n你发给 %s 的邮件没有送达。\r\n\r\n", o.RcptTo, o.RcptTo)
	fmt.Fprintf(&b, "Reason / 原因: %s\r\n\r\n", cause)
	fmt.Fprintf(&b, "Subject / 主题: %s\r\nDate / 时间: %s\r\n", subject, date)
	sp, err := a.store.SpoolBytes(b.Bytes())
	if err != nil {
		log.Printf("bounce to %s: %v", o.MailFrom, err)
		return
	}
	defer sp.Close()
	if err := a.Deliver(ctx, &Inbound{MailFrom: "", Rcpts: []string{o.MailFrom}, Msg: sp, Local: true}); err != nil {
		log.Printf("bounce to %s: %v", o.MailFrom, err)
	}
}
