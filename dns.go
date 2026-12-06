package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"blitiri.com.ar/go/spf"
)

// DNSRecord is one record the domain needs, together with what is published right now.
type DNSRecord struct {
	Purpose  string   // what the record is for
	Type     string   // A, MX, TXT, PTR, SRV
	Host     string   // name relative to the domain, as most DNS panels want it
	FQDN     string   // full name that was queried
	Value    string   // the value to publish
	Status   string   // ok | missing | wrong | error
	Found    []string // values currently published
	Note     string
	Optional bool
}

func (r DNSRecord) Ready() bool { return r.Status == "ok" }

func relHost(fqdn, domain string) string {
	if fqdn == domain {
		return "@"
	}
	if strings.HasSuffix(fqdn, "."+domain) {
		return strings.TrimSuffix(fqdn, "."+domain)
	}
	return fqdn + "."
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func trimDot(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func spfRecords(txts []string) (out []string) {
	for _, t := range txts {
		if l := strings.ToLower(strings.TrimSpace(t)); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			out = append(out, t)
		}
	}
	return
}

// dkimP extracts the p= public key from a DKIM TXT record, ignoring whitespace.
func dkimP(txt string) string {
	for _, part := range strings.Split(txt, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(k) == "p" {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

// CheckDNS looks up every record the domain needs and reports which are ready and
// which still have to be added or changed, described in language l.
func (a *App) CheckDNS(ctx context.Context, d *Domain, l *Locale) []DNSRecord {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	res := a.resolver()
	host := a.Hostname()
	ip4 := a.store.Get("public_ipv4")
	ip6 := a.store.Get("public_ipv6")
	wild := "domailm-check-" + randomToken(4) + "." + d.Name

	var checks []func() DNSRecord
	add := func(f func() DNSRecord) { checks = append(checks, f) }
	fail := func(r DNSRecord, err error) DNSRecord {
		if notFound(err) {
			r.Status = "missing"
		} else {
			r.Status, r.Note = "error", l.T("dns.note.lookup_failed", "err", err)
		}
		return r
	}

	// A / AAAA for the mail host
	addrCheck := func(typ, want, purpose string) {
		add(func() DNSRecord {
			r := DNSRecord{Purpose: purpose, Type: typ, Host: relHost(host, d.Name), FQDN: host, Value: want}
			if want == "" {
				r.Status, r.Note = "error", l.T("dns.note.no_ip")
				return r
			}
			ips, err := res.LookupIPAddr(ctx, host)
			if err != nil {
				return fail(r, err)
			}
			wantIP := net.ParseIP(want)
			for _, ip := range ips {
				if (ip.IP.To4() != nil) != (typ == "A") {
					continue
				}
				r.Found = append(r.Found, ip.IP.String())
				if ip.IP.Equal(wantIP) {
					r.Status = "ok"
				}
			}
			if r.Status == "" {
				r.Status = "wrong"
				if len(r.Found) == 0 {
					r.Status = "missing"
				}
			}
			return r
		})
	}
	addrCheck("A", ip4, l.T("dns.purpose.a"))
	if ip6 != "" {
		addrCheck("AAAA", ip6, l.T("dns.purpose.aaaa"))
	}

	// MX
	mxCheck := func(name, hostLabel, purpose string) {
		add(func() DNSRecord {
			r := DNSRecord{Purpose: purpose, Type: "MX", Host: hostLabel, FQDN: name, Value: "10 " + host + "."}
			mxs, err := res.LookupMX(ctx, name)
			if err != nil {
				return fail(r, err)
			}
			for _, mx := range mxs {
				r.Found = append(r.Found, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
				if trimDot(mx.Host) == host {
					r.Status = "ok"
				}
			}
			if r.Status == "" {
				r.Status, r.Note = "wrong", l.T("dns.note.mx_elsewhere")
				if len(mxs) == 0 {
					r.Status, r.Note = "missing", ""
				}
			}
			return r
		})
	}
	mxCheck(d.Name, "@", l.T("dns.purpose.mx"))

	// SPF: ready when the published policy actually authorises this server.
	spfCheck := func(name, hostLabel, purpose string) {
		add(func() DNSRecord {
			r := DNSRecord{Purpose: purpose, Type: "TXT", Host: hostLabel, FQDN: name, Value: "v=spf1 mx -all"}
			txts, err := res.LookupTXT(ctx, name)
			if err != nil && !notFound(err) {
				return fail(r, err)
			}
			r.Found = spfRecords(txts)
			switch {
			case len(r.Found) == 0:
				r.Status = "missing"
			case len(r.Found) > 1:
				r.Status, r.Note = "wrong", l.T("dns.note.spf_multiple")
			case ip4 == "":
				r.Status, r.Note = "error", l.T("dns.note.spf_no_ip")
			default:
				result, _ := spf.CheckHostWithSender(net.ParseIP(ip4), host, "postmaster@"+name, spf.WithResolver(res), spf.WithContext(ctx))
				if result == spf.Pass {
					r.Status = "ok"
				} else {
					r.Status = "wrong"
					r.Note = l.T("dns.note.spf_not_allowed", "result", fmt.Sprint(result), "ip", ip4)
				}
			}
			return r
		})
	}
	spfCheck(d.Name, "@", l.T("dns.purpose.spf"))

	// DKIM
	add(func() DNSRecord {
		name := d.DKIMSelector + "._domainkey." + d.Name
		pub := d.dkimPublicValue()
		r := DNSRecord{Purpose: l.T("dns.purpose.dkim"), Type: "TXT", Host: relHost(name, d.Name), FQDN: name,
			Value: "v=DKIM1; k=rsa; p=" + pub,
			Note:  l.T("dns.note.dkim_long")}
		txts, err := res.LookupTXT(ctx, name)
		if err != nil {
			return fail(r, err)
		}
		for _, t := range txts {
			if p := dkimP(t); p != "" {
				r.Found = append(r.Found, t)
				if p == pub {
					r.Status, r.Note = "ok", ""
				}
			}
		}
		if r.Status == "" {
			r.Status = "wrong"
			if len(r.Found) == 0 {
				r.Status = "missing"
			} else {
				r.Note = l.T("dns.note.dkim_mismatch")
			}
		}
		return r
	})

	// DMARC: any valid policy counts as ready.
	add(func() DNSRecord {
		name := "_dmarc." + d.Name
		r := DNSRecord{Purpose: l.T("dns.purpose.dmarc"), Type: "TXT", Host: "_dmarc", FQDN: name,
			Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + d.Name}
		txts, err := res.LookupTXT(ctx, name)
		if err != nil {
			return fail(r, err)
		}
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				r.Found = append(r.Found, t)
				r.Status = "ok"
				if strings.Contains(strings.ToLower(strings.ReplaceAll(t, " ", "")), "p=none") {
					r.Note = l.T("dns.note.dmarc_none")
				}
			}
		}
		if r.Status == "" {
			r.Status = "missing"
		}
		return r
	})

	// PTR
	if ip4 != "" {
		add(func() DNSRecord {
			r := DNSRecord{Purpose: l.T("dns.purpose.ptr"), Type: "PTR", Host: ip4, FQDN: ip4, Value: host + ".",
				Note: l.T("dns.note.ptr")}
			names, err := res.LookupAddr(ctx, ip4)
			if err != nil {
				return fail(r, err)
			}
			for _, n := range names {
				r.Found = append(r.Found, n)
				if trimDot(n) == host {
					r.Status, r.Note = "ok", ""
				}
			}
			if r.Status == "" {
				r.Status = "wrong"
				if len(names) == 0 {
					r.Status = "missing"
				}
			}
			return r
		})
	}

	// MTA-STS: published only when switched on in the system settings.
	if id := a.ownSTSID(); id != "" {
		add(func() DNSRecord {
			name := "mta-sts." + d.Name
			r := DNSRecord{Purpose: l.T("dns.purpose.mta_sts_host"), Type: "CNAME",
				Host: "mta-sts", FQDN: name, Value: host + "."}
			addrs, err := res.LookupHost(ctx, name)
			if err != nil {
				return fail(r, err)
			}
			mine, _ := res.LookupHost(ctx, host)
			r.Found = addrs
			for _, x := range addrs {
				for _, y := range mine {
					if x == y {
						r.Status = "ok"
					}
				}
			}
			if r.Status == "" {
				r.Status, r.Note = "wrong", l.T("dns.note.mta_sts_host")
			}
			return r
		})
		add(func() DNSRecord {
			name := "_mta-sts." + d.Name
			r := DNSRecord{Purpose: l.T("dns.purpose.mta_sts_id"), Type: "TXT", Host: "_mta-sts", FQDN: name,
				Value: "v=STSv1; id=" + id}
			txts, err := res.LookupTXT(ctx, name)
			if err != nil {
				return fail(r, err)
			}
			for _, t := range txts {
				if strings.HasPrefix(t, "v=STSv1") {
					r.Found = append(r.Found, t)
					if strings.Contains(strings.ReplaceAll(t, " ", ""), "id="+id) {
						r.Status = "ok"
					}
				}
			}
			if r.Status == "" {
				r.Status = "missing"
				if len(r.Found) > 0 {
					r.Status, r.Note = "wrong", l.T("dns.note.mta_sts_id")
				}
			}
			return r
		})
	}
	add(func() DNSRecord {
		name := "_smtp._tls." + d.Name
		r := DNSRecord{Purpose: l.T("dns.purpose.tls_rpt"), Type: "TXT", Host: "_smtp._tls", FQDN: name,
			Value: "v=TLSRPTv1; rua=mailto:postmaster@" + d.Name, Optional: true}
		txts, err := res.LookupTXT(ctx, name)
		if err != nil {
			return fail(r, err)
		}
		for _, t := range txts {
			if strings.HasPrefix(t, "v=TLSRPTv1") {
				r.Found = append(r.Found, t)
				r.Status = "ok"
			}
		}
		if r.Status == "" {
			r.Status = "missing"
		}
		return r
	})

	if d.IncludeSubdomains {
		mxCheck(wild, "*", l.T("dns.purpose.mx_sub"))
		spfCheck(wild, "*", l.T("dns.purpose.spf_sub"))
	}

	// Optional SRV records for mail-client autodiscovery.
	srvCheck := func(service string, port int, purpose string) {
		add(func() DNSRecord {
			name := "_" + service + "._tcp." + d.Name
			r := DNSRecord{Purpose: purpose, Type: "SRV", Host: "_" + service + "._tcp", FQDN: name,
				Value: fmt.Sprintf("0 1 %d %s.", port, host), Optional: true}
			_, srvs, err := res.LookupSRV(ctx, service, "tcp", d.Name)
			if err != nil {
				return fail(r, err)
			}
			for _, s := range srvs {
				r.Found = append(r.Found, fmt.Sprintf("%d %d %d %s", s.Priority, s.Weight, s.Port, s.Target))
				if trimDot(s.Target) == host && int(s.Port) == port {
					r.Status = "ok"
				}
			}
			if r.Status == "" {
				r.Status = "wrong"
				if len(srvs) == 0 {
					r.Status = "missing"
				}
			}
			return r
		})
	}
	srvCheck("imaps", 993, l.T("dns.purpose.srv_imaps"))
	srvCheck("submissions", 465, l.T("dns.purpose.srv_submissions"))

	out := make([]DNSRecord, len(checks))
	var wg sync.WaitGroup
	for i, f := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = f()
			if out[i].Host == "*" {
				// Wildcards are probed through a random label; show the name to configure.
				out[i].FQDN = "*." + d.Name
			}
		}()
	}
	wg.Wait()
	return out
}

// Probe is a non-DNS readiness check.
type Probe struct {
	Name   string
	OK     bool
	Detail string
}

// CheckConnectivity verifies the things DNS cannot show: that outbound port 25 is
// open and that the server holds a certificate for its hostname.
func (a *App) CheckConnectivity(ctx context.Context, l *Locale) []Probe {
	var out []Probe
	target := a.cfg.Port25Probe
	if target == "" {
		target = "gmail-smtp-in.l.google.com:25"
	}
	p := Probe{Name: l.T("dns.probe.port25")}
	conn, err := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		p.Detail = l.T("dns.probe.port25_blocked", "target", target, "err", err)
	} else {
		conn.Close()
		p.OK, p.Detail = true, l.T("dns.probe.port25_ok", "target", target)
	}
	out = append(out, p)

	c := Probe{Name: l.T("dns.probe.cert")}
	c.OK, c.Detail = a.tls.Status(a.Hostname(), l)
	out = append(out, c)
	return out
}
