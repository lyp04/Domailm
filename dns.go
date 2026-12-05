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
// which still have to be added or changed.
func (a *App) CheckDNS(ctx context.Context, d *Domain) []DNSRecord {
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
			r.Status, r.Note = "error", "查询失败："+err.Error()
		}
		return r
	}

	// A / AAAA for the mail host
	addrCheck := func(typ, want, purpose string) {
		add(func() DNSRecord {
			r := DNSRecord{Purpose: purpose, Type: typ, Host: relHost(host, d.Name), FQDN: host, Value: want}
			if want == "" {
				r.Status, r.Note = "error", "还没有填写服务器公网 IP，请到「系统设置」里填写"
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
	addrCheck("A", ip4, "邮件服务器主机名指向本机")
	if ip6 != "" {
		addrCheck("AAAA", ip6, "邮件服务器主机名指向本机 (IPv6)")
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
				r.Status, r.Note = "wrong", "MX 指向了别的服务器，来信不会到这里"
				if len(mxs) == 0 {
					r.Status, r.Note = "missing", ""
				}
			}
			return r
		})
	}
	mxCheck(d.Name, "@", "收信：让别人知道把信投到哪")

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
				r.Status, r.Note = "wrong", "存在多条 SPF 记录，只能保留一条"
			case ip4 == "":
				r.Status, r.Note = "error", "填写服务器公网 IP 后才能验证 SPF 是否放行本机"
			default:
				result, _ := spf.CheckHostWithSender(net.ParseIP(ip4), host, "postmaster@"+name, spf.WithResolver(res), spf.WithContext(ctx))
				if result == spf.Pass {
					r.Status = "ok"
				} else {
					r.Status = "wrong"
					r.Note = fmt.Sprintf("现有 SPF 没有放行本机（结果 %s）。在现有记录里加入 mx 或 ip4:%s 即可，不必整条替换", result, ip4)
				}
			}
			return r
		})
	}
	spfCheck(d.Name, "@", "发信：声明哪些服务器可以用这个域名发信 (SPF)")

	// DKIM
	add(func() DNSRecord {
		name := d.DKIMSelector + "._domainkey." + d.Name
		pub := d.dkimPublicValue()
		r := DNSRecord{Purpose: "发信：邮件签名公钥 (DKIM)", Type: "TXT", Host: relHost(name, d.Name), FQDN: name,
			Value: "v=DKIM1; k=rsa; p=" + pub,
			Note:  "值超过 255 个字符，多数 DNS 面板会自动拆分；若报错请手动拆成两段带引号的字符串"}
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
				r.Note = "已有记录的公钥与本机不一致，请替换"
			}
		}
		return r
	})

	// DMARC: any valid policy counts as ready.
	add(func() DNSRecord {
		name := "_dmarc." + d.Name
		r := DNSRecord{Purpose: "发信：告诉收件方验证失败时怎么处理 (DMARC)", Type: "TXT", Host: "_dmarc", FQDN: name,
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
					r.Note = "当前策略是 p=none（只观察不拦截），确认发信正常后建议改为 quarantine"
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
			r := DNSRecord{Purpose: "发信：IP 反向解析，缺失时容易被大邮箱拒收", Type: "PTR", Host: ip4, FQDN: ip4, Value: host + ".",
				Note: "反向解析不在域名 DNS 里设置，要到 VPS 服务商的控制台（或发工单）设置"}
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
			r := DNSRecord{Purpose: "MTA-STS：发布强制 TLS 策略的网址（需要 HTTPS 证书，-autocert 会自动申请）", Type: "CNAME",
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
				r.Status, r.Note = "wrong", "mta-sts 子域没有指向本机"
			}
			return r
		})
		add(func() DNSRecord {
			name := "_mta-sts." + d.Name
			r := DNSRecord{Purpose: "MTA-STS：策略版本号，策略变化时要同步更新", Type: "TXT", Host: "_mta-sts", FQDN: name,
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
					r.Status, r.Note = "wrong", "id 与当前策略不一致，发信方会继续使用旧策略"
				}
			}
			return r
		})
	}
	add(func() DNSRecord {
		name := "_smtp._tls." + d.Name
		r := DNSRecord{Purpose: "可选：接收其他服务器发来的 TLS 投递报告 (TLS-RPT)", Type: "TXT", Host: "_smtp._tls", FQDN: name,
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
		mxCheck(wild, "*", "子域收信：任意子域的来信都投到本机")
		spfCheck(wild, "*", "子域发信：任意子域的 SPF")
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
	srvCheck("imaps", 993, "可选：邮件客户端自动发现 IMAP 服务器")
	srvCheck("submissions", 465, "可选：邮件客户端自动发现发信服务器")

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
func (a *App) CheckConnectivity(ctx context.Context) []Probe {
	var out []Probe
	target := a.cfg.Port25Probe
	if target == "" {
		target = "gmail-smtp-in.l.google.com:25"
	}
	p := Probe{Name: "出站 25 端口（直接投递需要）"}
	conn, err := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		p.Detail = "连不上 " + target + "：" + err.Error() + "。多数云厂商默认封 25 端口，需要申请解封"
	} else {
		conn.Close()
		p.OK, p.Detail = true, "可以连到 "+target
	}
	out = append(out, p)

	c := Probe{Name: "TLS 证书"}
	c.OK, c.Detail = a.tls.Status(a.Hostname())
	out = append(out, c)
	return out
}
