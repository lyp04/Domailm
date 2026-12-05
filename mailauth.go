package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"golang.org/x/net/publicsuffix"
)

// resolver builds a DNS resolver from the "dns_resolver" setting: "system", or a
// comma-separated list of host:port servers that are queried directly so results
// are not affected by a local cache.
func (a *App) resolver() *net.Resolver {
	spec := a.cfg.DNSServers
	if spec == "" {
		spec = a.store.GetDefault("dns_resolver", "1.1.1.1:53,8.8.8.8:53")
	}
	if spec == "system" {
		return net.DefaultResolver
	}
	servers := strings.Split(spec, ",")
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			var lastErr error
			for _, srv := range servers {
				srv = strings.TrimSpace(srv)
				if !strings.Contains(srv, ":") {
					srv += ":53"
				}
				c, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// ---------- DKIM keys & signing ----------

func generateDKIMKey() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func parseDKIMKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid DKIM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("DKIM key is not RSA")
	}
	return rk, nil
}

// dkimPublicValue is the p= value for the DNS TXT record.
func (d *Domain) dkimPublicValue() string {
	k, err := parseDKIMKey(d.DKIMKeyPEM)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(der)
}

func dkimOptions(d *Domain, key crypto.Signer) *dkim.SignOptions {
	return &dkim.SignOptions{
		Domain:                 d.Name,
		Selector:               d.DKIMSelector,
		Signer:                 key,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		// Listing From twice ("oversigning") stops a second From header from being
		// added in transit without breaking the signature.
		HeaderKeys: []string{"From", "From", "To", "Cc", "Subject", "Subject", "Date", "Message-ID", "In-Reply-To", "References",
			"Reply-To", "MIME-Version", "Content-Type", "Content-Transfer-Encoding", "Auto-Submitted", "List-Unsubscribe"},
	}
}

func dkimSign(raw []byte, d *Domain) ([]byte, error) {
	key, err := parseDKIMKey(d.DKIMKeyPEM)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := dkim.Sign(&out, bytes.NewReader(raw), dkimOptions(d, key)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ---------- inbound authentication ----------

type AuthCheck struct {
	SPF, DKIM, DMARC string
	Policy           string // DMARC policy that applies when DMARC fails
	Aligned          bool   // SPF or DKIM passed for the From domain itself, so the sender is not forged
	Header           string // Authentication-Results header value
}

func (c AuthCheck) Summary() string {
	align := "fail"
	if c.Aligned {
		align = "pass"
	}
	return "spf=" + c.SPF + " dkim=" + c.DKIM + " dmarc=" + c.DMARC + " align=" + align
}

func orgDomain(d string) string {
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

func aligned(a, b string, mode dmarc.AlignmentMode) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == "" || b == "" {
		return false
	}
	if mode == dmarc.AlignmentStrict {
		return a == b
	}
	return orgDomain(a) == orgDomain(b)
}

// CheckAuth evaluates SPF, DKIM and DMARC for a message received from remoteIP.
func (a *App) CheckAuth(ctx context.Context, remoteIP net.IP, helo, mailFrom, headerFrom string, msg io.Reader) AuthCheck {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res := a.resolver()
	lookupTXT := func(name string) ([]string, error) { return res.LookupTXT(ctx, name) }
	out := AuthCheck{SPF: "none", DKIM: "none", DMARC: "none"}

	// SPF
	sender := mailFrom
	if sender == "" {
		sender = "postmaster@" + helo
	}
	_, spfDomain, _ := splitAddr(sender)
	if remoteIP != nil {
		r, _ := spf.CheckHostWithSender(remoteIP, helo, sender, spf.WithResolver(res), spf.WithContext(ctx))
		out.SPF = string(r)
	}

	// DKIM
	var passDomains []string
	var results []authres.Result
	results = append(results, &authres.SPFResult{Value: authres.ResultValue(out.SPF), From: sender, Helo: helo})
	verifs, _ := dkim.VerifyWithOptions(msg, &dkim.VerifyOptions{LookupTXT: lookupTXT, MaxVerifications: 6})
	for _, v := range verifs {
		var val authres.ResultValue = authres.ResultPass
		switch {
		case v.Err == nil:
			passDomains = append(passDomains, v.Domain)
		case dkim.IsTempFail(v.Err):
			val = authres.ResultTempError
		case dkim.IsPermFail(v.Err):
			val = authres.ResultPermError
		default:
			val = authres.ResultFail
		}
		results = append(results, &authres.DKIMResult{Value: val, Domain: v.Domain, Identifier: v.Identifier})
		if out.DKIM != "pass" {
			out.DKIM = string(val)
		}
	}

	// DMARC
	_, fromDomain, ok := splitAddr(headerFrom)
	if ok {
		out.Aligned = out.SPF == "pass" && mailFrom != "" && aligned(spfDomain, fromDomain, dmarc.AlignmentRelaxed)
		for _, d := range passDomains {
			out.Aligned = out.Aligned || aligned(d, fromDomain, dmarc.AlignmentRelaxed)
		}
		rec, err := dmarc.LookupWithOptions(fromDomain, &dmarc.LookupOptions{LookupTXT: lookupTXT})
		isSub := false
		if err != nil && !dmarc.IsTempFail(err) {
			if od := orgDomain(fromDomain); od != fromDomain {
				isSub = true
				rec, err = dmarc.LookupWithOptions(od, &dmarc.LookupOptions{LookupTXT: lookupTXT})
			}
		}
		switch {
		case err != nil && dmarc.IsTempFail(err):
			out.DMARC = "temperror"
		case err != nil || rec == nil:
			out.DMARC = "none"
		default:
			pass := out.SPF == "pass" && mailFrom != "" && aligned(spfDomain, fromDomain, rec.SPFAlignment)
			for _, d := range passDomains {
				if aligned(d, fromDomain, rec.DKIMAlignment) {
					pass = true
				}
			}
			if pass {
				out.DMARC = "pass"
			} else {
				out.DMARC = "fail"
				out.Policy = string(rec.Policy)
				if isSub && rec.SubdomainPolicy != "" {
					out.Policy = string(rec.SubdomainPolicy)
				}
			}
		}
		results = append(results, &authres.DMARCResult{Value: authres.ResultValue(out.DMARC), From: fromDomain})
	}

	out.Header = authres.Format(a.Hostname(), results)
	return out
}
