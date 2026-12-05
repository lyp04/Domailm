package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DANE for SMTP (RFC 7672): a DNSSEC-signed domain can publish TLSA records that pin
// its mail servers' certificates. When they exist, delivery must use TLS and the server
// must present a matching certificate; this defeats both STARTTLS stripping and forged
// certificates.
//
// DNSSEC validation is left to the resolver, so its "authenticated data" flag must be
// trustworthy. That holds for a resolver on this machine, and for well-known public
// validating resolvers reached over DNS-over-TLS, whose certificate authenticates the
// answer in transit. Any other resolver is not trusted unless outbound_dane=on.

type tlsaRecord struct {
	Usage, Selector, MatchingType uint8
	Data                          []byte
}

// secureResolver queries a validating resolver and reports the AD flag.
type secureResolver struct {
	client *dns.Client
	addrs  []string
}

// Public resolvers that validate DNSSEC and serve DNS-over-TLS, by address.
var dotNames = map[string]string{
	"1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com",
	"2606:4700:4700::1111": "cloudflare-dns.com", "2606:4700:4700::1001": "cloudflare-dns.com",
	"8.8.8.8": "dns.google", "8.8.4.4": "dns.google",
	"2001:4860:4860::8888": "dns.google", "2001:4860:4860::8844": "dns.google",
	"9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net",
	"2620:fe::fe": "dns.quad9.net", "2620:fe::9": "dns.quad9.net",
}

// daneResolver returns the resolver whose DNSSEC verdict is trusted, or nil when DANE
// is off or no trustworthy resolver is configured.
func (a *App) daneResolver() *secureResolver {
	mode := a.store.GetDefault("outbound_dane", "auto")
	if mode == "off" {
		return nil
	}
	spec := a.cfg.DNSServers
	if spec == "" {
		spec = a.store.GetDefault("dns_resolver", "1.1.1.1:53,8.8.8.8:53")
	}
	var servers []string
	if spec == "system" {
		cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil {
			return nil
		}
		for _, s := range cc.Servers {
			servers = append(servers, net.JoinHostPort(s, cc.Port))
		}
	} else {
		for _, s := range strings.Split(spec, ",") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(s); err != nil {
				s = net.JoinHostPort(s, "53")
			}
			servers = append(servers, s)
		}
	}
	var local, dot []string
	var dotName string
	for _, s := range servers {
		host, _, _ := net.SplitHostPort(s)
		ip := net.ParseIP(host)
		switch {
		case ip != nil && ip.IsLoopback():
			local = append(local, s)
		case dotNames[host] != "" && (dotName == "" || dotName == dotNames[host]):
			dotName = dotNames[host]
			dot = append(dot, net.JoinHostPort(host, "853"))
		}
	}
	switch {
	case len(local) > 0:
		return &secureResolver{client: &dns.Client{Net: "udp", Timeout: 5 * time.Second}, addrs: local}
	case len(dot) > 0:
		return &secureResolver{client: &dns.Client{Net: "tcp-tls", Timeout: 8 * time.Second,
			TLSConfig: &tls.Config{ServerName: dotName, MinVersion: tls.VersionTLS12}}, addrs: dot}
	case mode == "on" && len(servers) > 0:
		return &secureResolver{client: &dns.Client{Net: "udp", Timeout: 5 * time.Second}, addrs: servers}
	}
	return nil
}

// query asks for one record type and returns the answer and whether it was validated.
// A name that does not exist yields a *net.DNSError with IsNotFound set.
func (r *secureResolver) query(ctx context.Context, name string, qtype uint16) (*dns.Msg, bool, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, true)
	m.AuthenticatedData = true
	var lastErr error
	for _, addr := range r.addrs {
		resp, _, err := r.client.ExchangeContext(ctx, m, addr)
		if err == nil && resp.Truncated && r.client.Net == "udp" {
			tcp := *r.client
			tcp.Net = "tcp"
			resp, _, err = tcp.ExchangeContext(ctx, m, addr)
		}
		if err != nil {
			lastErr = err
			continue
		}
		switch resp.Rcode {
		case dns.RcodeSuccess:
			return resp, resp.AuthenticatedData, nil
		case dns.RcodeNameError:
			return resp, resp.AuthenticatedData, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		default:
			lastErr = fmt.Errorf("%s for %s %s", dns.RcodeToString[resp.Rcode], name, dns.TypeToString[qtype])
		}
	}
	return nil, false, lastErr
}

func (r *secureResolver) lookupMX(ctx context.Context, domain string) ([]*net.MX, bool, error) {
	resp, secure, err := r.query(ctx, domain, dns.TypeMX)
	if err != nil {
		return nil, false, err
	}
	var out []*net.MX
	for _, rr := range resp.Answer {
		if mx, ok := rr.(*dns.MX); ok {
			out = append(out, &net.MX{Host: mx.Mx, Pref: mx.Preference})
		}
	}
	if len(out) == 0 {
		return nil, false, &net.DNSError{Err: "no MX record", Name: domain, IsNotFound: true}
	}
	return out, secure, nil
}

// lookupTLSA returns the usable TLSA records for a host's SMTP port. Records from an
// unsigned zone do not count. A missing record is not an error.
func (a *App) lookupTLSA(ctx context.Context, host string, port int) ([]tlsaRecord, error) {
	r := a.daneResolver()
	if r == nil {
		return nil, nil
	}
	resp, secure, err := r.query(ctx, fmt.Sprintf("_%d._tcp.%s", port, host), dns.TypeTLSA)
	if err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if !secure {
		return nil, nil
	}
	var out []tlsaRecord
	for _, rr := range resp.Answer {
		t, ok := rr.(*dns.TLSA)
		if !ok {
			continue
		}
		// RFC 7672 3.1.3: PKIX-TA(0) and PKIX-EE(1) are not used for SMTP.
		if t.Usage != 2 && t.Usage != 3 || t.Selector > 1 || t.MatchingType > 2 {
			continue
		}
		data, err := hex.DecodeString(t.Certificate)
		if err != nil {
			continue
		}
		out = append(out, tlsaRecord{t.Usage, t.Selector, t.MatchingType, data})
	}
	return out, nil
}

func (t tlsaRecord) matches(c *x509.Certificate) bool {
	data := c.Raw
	if t.Selector == 1 {
		data = c.RawSubjectPublicKeyInfo
	}
	switch t.MatchingType {
	case 1:
		s := sha256.Sum256(data)
		data = s[:]
	case 2:
		s := sha512.Sum512(data)
		data = s[:]
	}
	return bytes.Equal(data, t.Data)
}

// verifyDANE checks the server's certificate chain against TLSA records.
// DANE-EE(3) pins the server's own key: names and dates are deliberately not checked.
// DANE-TA(2) pins a trust anchor in the chain, which must then issue a valid
// certificate for the host name.
func verifyDANE(cs tls.ConnectionState, recs []tlsaRecord, host string) error {
	certs := cs.PeerCertificates
	if len(certs) == 0 {
		return errors.New("no certificate")
	}
	for _, r := range recs {
		if r.Usage == 3 && r.matches(certs[0]) {
			return nil
		}
	}
	for _, r := range recs {
		if r.Usage != 2 {
			continue
		}
		for i, c := range certs {
			if !r.matches(c) {
				continue
			}
			roots := x509.NewCertPool()
			roots.AddCert(c)
			inter := x509.NewCertPool()
			for _, ic := range certs[1:i] {
				inter.AddCert(ic)
			}
			if i == 0 {
				// The anchor is the leaf itself (a self-issued certificate).
				if err := certs[0].VerifyHostname(host); err == nil {
					return nil
				}
				continue
			}
			if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter}); err == nil {
				return nil
			}
		}
	}
	return errors.New("certificate matches none of the TLSA records")
}
