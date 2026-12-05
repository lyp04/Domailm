package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MTA-STS (RFC 8461) lets a domain declare, over HTTPS, that its mail servers always
// have valid certificates. A sender that knows the policy refuses to deliver over an
// unverified or missing TLS connection, which defeats STARTTLS stripping by anyone
// between the two servers. This file implements both sides: honouring other domains'
// policies when sending, and publishing a policy for our own domains.

type stsPolicy struct {
	Mode   string // enforce, testing or none
	MX     []string
	MaxAge int64 // seconds
}

func parseSTSPolicy(body string) (*stsPolicy, error) {
	p := &stsPolicy{}
	version := ""
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "version":
			version = v
		case "mode":
			p.Mode = v
		case "mx":
			p.MX = append(p.MX, strings.ToLower(strings.TrimSuffix(v, ".")))
		case "max_age":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("bad max_age %q", v)
			}
			p.MaxAge = min(n, 31557600)
		}
	}
	switch {
	case version != "STSv1":
		return nil, fmt.Errorf("unsupported version %q", version)
	case p.Mode != "enforce" && p.Mode != "testing" && p.Mode != "none":
		return nil, fmt.Errorf("bad mode %q", p.Mode)
	case p.Mode != "none" && len(p.MX) == 0:
		return nil, errors.New("no mx entries")
	case p.MaxAge == 0:
		return nil, errors.New("no max_age")
	}
	return p, nil
}

// matches reports whether an MX host is allowed; "*.example.com" covers exactly one
// extra label.
func (p *stsPolicy) matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, m := range p.MX {
		if m == host {
			return true
		}
		if rest, ok := strings.CutPrefix(m, "*."); ok {
			if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
				return true
			}
		}
	}
	return false
}

func (p *stsPolicy) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "version: STSv1\nmode: %s\n", p.Mode)
	for _, m := range p.MX {
		fmt.Fprintf(&b, "mx: %s\n", m)
	}
	fmt.Fprintf(&b, "max_age: %d\n", p.MaxAge)
	return b.String()
}

// mtaSTSCache serialises policy fetches per domain.
type mtaSTSCache struct {
	mu       sync.Mutex
	inflight map[string]*sync.Mutex
}

func (c *mtaSTSCache) lock(domain string) func() {
	c.mu.Lock()
	if c.inflight == nil {
		c.inflight = map[string]*sync.Mutex{}
	}
	m := c.inflight[domain]
	if m == nil {
		m = &sync.Mutex{}
		c.inflight[domain] = m
	}
	c.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// mtaSTSPolicy returns the policy that applies to mail for domain, or nil when there is
// none (or it says mode: none). Policies are cached for their max_age, so a policy keeps
// protecting a domain even when an attacker later blocks the DNS or HTTPS lookups.
func (a *App) mtaSTSPolicy(ctx context.Context, domain string) *stsPolicy {
	defer a.mtaSTS.lock(domain)()
	cachedID, cached := a.store.cachedSTS(domain)

	id, txtErr := a.lookupSTSRecord(ctx, domain)
	switch {
	case txtErr != nil || id == "":
		// No record now (or the lookup failed): a cached policy stays in force.
		return activeSTS(cached)
	case cached != nil && id == cachedID:
		return activeSTS(cached)
	}
	p, err := a.fetchSTSPolicy(ctx, domain)
	if err != nil {
		log.Printf("MTA-STS policy for %s: %v", domain, err)
		return activeSTS(cached)
	}
	a.store.saveSTS(domain, id, p)
	return activeSTS(p)
}

func activeSTS(p *stsPolicy) *stsPolicy {
	if p == nil || p.Mode == "none" {
		return nil
	}
	return p
}

func (a *App) lookupSTSRecord(ctx context.Context, domain string) (string, error) {
	txts, err := a.resolver().LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		if notFound(err) {
			return "", nil
		}
		return "", err
	}
	var id string
	n := 0
	for _, t := range txts {
		if !strings.HasPrefix(t, "v=STSv1") {
			continue
		}
		n++
		for _, f := range strings.Split(t, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && k == "id" {
				id = v
			}
		}
	}
	if n != 1 {
		return "", nil // zero or several records: no valid policy indication
	}
	return id, nil
}

func (a *App) fetchSTSPolicy(ctx context.Context, domain string) (*stsPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:     a.dialer().DialContext,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		// RFC 8461 3.3: redirects are not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "text/plain" {
		return nil, fmt.Errorf("policy served as %q, not text/plain", mt)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseSTSPolicy(string(body))
}

func (s *Store) cachedSTS(domain string) (string, *stsPolicy) {
	var id, text string
	err := s.db.QueryRow(`SELECT policy_id, policy FROM mta_sts_cache WHERE domain=? AND expires_at>?`, domain, now()).Scan(&id, &text)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("MTA-STS cache: %v", err)
		}
		return "", nil
	}
	p, err := parseSTSPolicy(text)
	if err != nil {
		return "", nil
	}
	return id, p
}

func (s *Store) saveSTS(domain, id string, p *stsPolicy) {
	s.db.Exec(`INSERT INTO mta_sts_cache(domain, policy_id, policy, fetched_at, expires_at) VALUES(?,?,?,?,?)
		ON CONFLICT(domain) DO UPDATE SET policy_id=excluded.policy_id, policy=excluded.policy,
		fetched_at=excluded.fetched_at, expires_at=excluded.expires_at`, domain, id, p.String(), now(), now()+p.MaxAge)
}

// PruneMTASTS forgets expired policies.
func (s *Store) PruneMTASTS() {
	s.db.Exec(`DELETE FROM mta_sts_cache WHERE expires_at<?`, now())
}

// ---------- publishing our own policy ----------

// ownSTSMode is the policy published for our domains: off, testing or enforce.
func (a *App) ownSTSMode() string {
	switch m := a.store.Get("mta_sts_mode"); m {
	case "testing", "enforce":
		return m
	}
	return "off"
}

func (a *App) ownSTSPolicy() *stsPolicy {
	mode := a.ownSTSMode()
	if mode == "off" {
		return nil
	}
	age := int64(86400)
	if mode == "enforce" {
		age = 7 * 86400
	}
	return &stsPolicy{Mode: mode, MX: []string{a.Hostname()}, MaxAge: age}
}

// ownSTSID is the id published in _mta-sts TXT records; it changes with the policy.
func (a *App) ownSTSID() string {
	p := a.ownSTSPolicy()
	if p == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(p.String()))
	return hex.EncodeToString(sum[:8])
}

// handleMTASTS serves https://mta-sts.<domain>/.well-known/mta-sts.txt.
func (a *App) handleMTASTS(w http.ResponseWriter, r *http.Request) {
	p := a.ownSTSPolicy()
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if p == nil || !a.isSTSHost(host) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "max-age=3600")
	io.WriteString(w, p.String())
}

// isSTSHost reports whether host is mta-sts.<one of our domains>.
func (a *App) isSTSHost(host string) bool {
	d, ok := strings.CutPrefix(strings.ToLower(host), "mta-sts.")
	if !ok {
		return false
	}
	domains, _ := a.store.Domains()
	for _, x := range domains {
		if x.Name == d {
			return true
		}
	}
	return false
}
