package main

import (
	"context"
	"fmt"
	"net"
	"net/mail"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"
)

// Inbound mail passes these layers, cheapest first. Each can reject during the SMTP
// conversation (so the sender learns about it and nothing is bounced to a forged
// address), or add to a score that files the message as junk:
//
//  1. connection: banned addresses (guard.go), DNS blocklists, reverse DNS, HELO
//  2. envelope:   sender blocklist, relay and address probing, optional greylisting
//  3. message:    SPF / DKIM / DMARC (a failing p=reject domain is refused), header
//                 forgery heuristics, executable attachments
//  4. AI:         category and phishing judgement for whatever is left (ai.go)

// ---------- settings ----------

type spamSettings struct {
	DNSBL        []string
	DNSBLReject  bool // reject listed senders outright instead of scoring them
	DNSBLSystem  bool // query blocklists through the system resolver
	Greylist     bool
	JunkScore    float64
	RejectScore  float64
	BlockExec    bool
	CheckRDNS    bool
	RejectNoRDNS bool
}

const defaultDNSBL = "zen.spamhaus.org, bl.spamcop.net"

func (a *App) spamSettings() spamSettings {
	st := a.store
	num := func(k string, def float64) float64 {
		if v, err := strconv.ParseFloat(st.Get(k), 64); err == nil && v > 0 {
			return v
		}
		return def
	}
	var zones []string
	for _, z := range strings.FieldsFunc(st.GetDefault("spam_dnsbl", defaultDNSBL), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if z = strings.ToLower(strings.TrimSpace(z)); validDomain(z) {
			zones = append(zones, z)
		}
	}
	if st.Get("spam_dnsbl") == "off" {
		zones = nil
	}
	return spamSettings{
		DNSBL:        zones,
		DNSBLReject:  st.GetDefault("spam_dnsbl_action", "reject") == "reject",
		DNSBLSystem:  st.GetDefault("spam_dnsbl_resolver", "system") == "system",
		Greylist:     st.Get("spam_greylist") == "1",
		JunkScore:    num("spam_junk_score", 5),
		RejectScore:  num("spam_reject_score", 12),
		BlockExec:    st.GetDefault("spam_block_exec", "1") == "1",
		CheckRDNS:    st.GetDefault("spam_rdns", "1") == "1",
		RejectNoRDNS: st.Get("spam_rdns_reject") == "1",
	}
}

// ---------- verdict ----------

type spamHit struct {
	Rule  string
	Score float64
}

type spamVerdict struct {
	Score  float64
	Hits   []spamHit
	Reject string // when set, refuse the message with this text
}

func (v *spamVerdict) add(rule string, score float64) {
	v.Score += score
	v.Hits = append(v.Hits, spamHit{rule, score})
}

// Summary is stored with the message and shown in the UI, e.g. "6.5 SPF_FAIL(3.5) RDNS_NONE(1.5)".
func (v spamVerdict) Summary() string {
	if len(v.Hits) == 0 {
		return ""
	}
	parts := []string{strconv.FormatFloat(v.Score, 'f', 1, 64)}
	for _, h := range v.Hits {
		parts = append(parts, fmt.Sprintf("%s(%s)", h.Rule, strconv.FormatFloat(h.Score, 'f', -1, 64)))
	}
	return strings.Join(parts, " ")
}

// ---------- 1. connection ----------

// connInfo is what is learned about the connecting server, once per connection.
type connInfo struct {
	IP     net.IP
	PTR    string // first reverse name, "" if none
	FCrDNS bool   // the reverse name resolves back to IP
	Listed []string
	Errors []string // blocklist lookups that could not be answered
}

type connCheck struct {
	once sync.Once
	done chan struct{}
	info connInfo
}

// startConnCheck begins the DNS work for a new connection in the background, so that
// it overlaps with the SMTP greeting and envelope.
func (a *App) startConnCheck(ip net.IP) *connCheck {
	c := &connCheck{done: make(chan struct{}), info: connInfo{IP: ip}}
	if ip == nil || ip.IsLoopback() || a.guard.Allowed(ip) {
		close(c.done)
		return c
	}
	go func() {
		defer close(c.done)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		set := a.spamSettings()
		var wg sync.WaitGroup
		var mu sync.Mutex
		if set.CheckRDNS {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ptr, ok := a.fcrdns(ctx, ip)
				mu.Lock()
				c.info.PTR, c.info.FCrDNS = ptr, ok
				mu.Unlock()
			}()
		}
		res := a.resolver()
		if set.DNSBLSystem {
			res = net.DefaultResolver
		}
		for _, zone := range set.DNSBL {
			wg.Add(1)
			go func() {
				defer wg.Done()
				listed, err := dnsblLookup(ctx, res, ip, zone)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					c.info.Errors = append(c.info.Errors, zone+": "+err.Error())
					a.noteDNSBLError(zone, err)
				} else if listed {
					c.info.Listed = append(c.info.Listed, zone)
				}
			}()
		}
		wg.Wait()
		sort.Strings(c.info.Listed)
	}()
	return c
}

func (c *connCheck) wait() connInfo {
	<-c.done
	return c.info
}

// fcrdns returns the first PTR name of ip and whether it is forward-confirmed.
func (a *App) fcrdns(ctx context.Context, ip net.IP) (string, bool) {
	res := a.resolver()
	names, err := res.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return "", false
	}
	for i, n := range names {
		if i >= 3 {
			break
		}
		addrs, err := res.LookupIPAddr(ctx, n)
		if err != nil {
			continue
		}
		for _, x := range addrs {
			if x.IP.Equal(ip) {
				return trimDot(n), true
			}
		}
	}
	return trimDot(names[0]), false
}

// dnsblQueryName builds the reversed-address name a blocklist is queried with.
func dnsblQueryName(ip net.IP, zone string) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.%s", v4[3], v4[2], v4[1], v4[0], zone)
	}
	ip = ip.To16()
	var b strings.Builder
	for i := len(ip) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "%x.%x.", ip[i]&0xf, ip[i]>>4)
	}
	return b.String() + zone
}

// dnsblLookup reports whether ip is on a blocklist. Spamhaus answers 127.255.255.x
// instead of a listing when it refuses to serve the resolver (public resolvers, quota);
// that is an error, not a listing.
func dnsblLookup(ctx context.Context, res *net.Resolver, ip net.IP, zone string) (bool, error) {
	addrs, err := res.LookupHost(ctx, dnsblQueryName(ip, zone))
	if err != nil {
		if notFound(err) {
			return false, nil
		}
		return false, err
	}
	for _, s := range addrs {
		switch {
		case strings.HasPrefix(s, "127.255.255."):
			return false, fmt.Errorf("query refused (%s); this list does not answer public resolvers, run a local resolver or remove it", s)
		case strings.HasPrefix(s, "127."):
			return true, nil
		}
	}
	return false, nil
}

var dnsblErrs sync.Map // zone -> string, shown on the security page

func (a *App) noteDNSBLError(zone string, err error) {
	dnsblErrs.Store(zone, time.Now().Format("2006-01-02 15:04")+" "+err.Error())
}

// ---------- 2. envelope ----------

// blockedSender reports whether a sender is on the administrator's blocklist.
func (s *Store) blockedSender(addrs ...string) string {
	for _, addr := range addrs {
		for _, p := range patternCandidates(addr) {
			var id int64
			if s.db.QueryRow(`SELECT id FROM sender_blocks WHERE pattern=?`, p).Scan(&id) == nil {
				return p
			}
		}
	}
	return ""
}

type SenderBlock struct {
	ID      int64
	Pattern string
	Created time.Time
}

func (s *Store) SenderBlocks() ([]SenderBlock, error) {
	rows, err := s.db.Query(`SELECT id, pattern, created_at FROM sender_blocks ORDER BY pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SenderBlock
	for rows.Next() {
		var b SenderBlock
		var c int64
		if err := rows.Scan(&b.ID, &b.Pattern, &c); err != nil {
			return nil, err
		}
		b.Created = time.Unix(c, 0)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) AddSenderBlock(pattern string) error {
	_, err := s.db.Exec(`INSERT INTO sender_blocks(pattern, created_at) VALUES(?,?)`, pattern, now())
	return err
}

func (s *Store) DeleteSenderBlock(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sender_blocks WHERE id=?`, id)
	return err
}

// Greylisting asks an unknown sender to come back in a few minutes. Real mail servers
// retry; most spam software does not. A sender that retried once is trusted for 35 days.
const (
	greyDelay  = 5 * time.Minute
	greyExpire = 24 * time.Hour
	greyKeep   = 35 * 24 * time.Hour
)

func greyNet(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ipKey(ip)
}

// greylisted returns true when the delivery attempt must be deferred.
func (s *Store) greylisted(ip net.IP, from, rcpt string, t time.Time) bool {
	netKey := "net:" + greyNet(ip)
	var passed int
	var last int64
	if s.db.QueryRow(`SELECT passed, last_seen FROM greylist WHERE key=?`, netKey).Scan(&passed, &last) == nil && passed == 1 && t.Unix()-last < int64(greyKeep/time.Second) {
		s.db.Exec(`UPDATE greylist SET last_seen=? WHERE key=?`, t.Unix(), netKey)
		return false
	}
	key := strings.ToLower(greyNet(ip) + "|" + from + "|" + rcpt)
	var first int64
	err := s.db.QueryRow(`SELECT first_seen FROM greylist WHERE key=?`, key).Scan(&first)
	age := t.Unix() - first
	if err != nil || age > int64(greyExpire/time.Second) {
		s.db.Exec(`INSERT INTO greylist(key, first_seen, last_seen) VALUES(?,?,?)
			ON CONFLICT(key) DO UPDATE SET first_seen=excluded.first_seen, last_seen=excluded.last_seen, passed=0`, key, t.Unix(), t.Unix())
		return true
	}
	if age < int64(greyDelay/time.Second) {
		return true
	}
	s.db.Exec(`UPDATE greylist SET passed=1, last_seen=? WHERE key=?`, t.Unix(), key)
	s.db.Exec(`INSERT INTO greylist(key, first_seen, last_seen, passed) VALUES(?,?,?,1)
		ON CONFLICT(key) DO UPDATE SET passed=1, last_seen=excluded.last_seen`, netKey, t.Unix(), t.Unix())
	return false
}

func (s *Store) PruneGreylist() {
	s.db.Exec(`DELETE FROM greylist WHERE (passed=0 AND last_seen<?) OR last_seen<?`,
		time.Now().Add(-greyExpire).Unix(), time.Now().Add(-greyKeep).Unix())
}

// ---------- 3. message ----------

// File types mail clients would run when opened. Legitimate senders share these
// through links or archives, not as bare attachments.
var executableExt = map[string]bool{
	".exe": true, ".scr": true, ".com": true, ".pif": true, ".bat": true, ".cmd": true, ".vbs": true, ".vbe": true,
	".js": true, ".jse": true, ".wsf": true, ".wsh": true, ".hta": true, ".msi": true, ".msp": true, ".jar": true,
	".ps1": true, ".lnk": true, ".cpl": true, ".reg": true, ".dll": true, ".iso": true, ".img": true, ".vhd": true,
	".vhdx": true, ".appx": true, ".msix": true, ".scf": true, ".url": true, ".xll": true, ".chm": true,
}

func executableAttachment(atts []Attachment) string {
	for _, a := range atts {
		ext := strings.ToLower(path.Ext(strings.TrimSpace(a.Filename)))
		if executableExt[ext] {
			return a.Filename
		}
	}
	return ""
}

type messageFacts struct {
	Conn     connInfo
	Helo     string
	MailFrom string
	Auth     AuthCheck
	Header   textproto.Header
	Content  MailContent
	OwnFrom  bool // From claims one of this server's domains
}

// scoreMessage runs the message-level rules.
func (a *App) scoreMessage(f messageFacts, set spamSettings) spamVerdict {
	var v spamVerdict

	// Connection facts, gathered earlier.
	for _, z := range f.Conn.Listed {
		v.add("DNSBL_"+strings.ToUpper(strings.SplitN(z, ".", 2)[0]), 6)
	}
	if f.Conn.IP != nil && set.CheckRDNS && !a.guard.Allowed(f.Conn.IP) {
		switch {
		case f.Conn.PTR == "":
			v.add("RDNS_NONE", 1.5)
		case !f.Conn.FCrDNS:
			v.add("RDNS_MISMATCH", 1)
		}
	}
	helo := strings.ToLower(strings.TrimSuffix(f.Helo, "."))
	switch {
	case helo == "":
		v.add("HELO_MISSING", 1)
	case net.ParseIP(helo) != nil:
		v.add("HELO_BARE_IP", 1.5)
	case strings.HasPrefix(helo, "["):
		// An address literal is allowed, merely unusual for a mail server.
		v.add("HELO_IP_LITERAL", 0.5)
	case !strings.Contains(helo, "."):
		v.add("HELO_NOT_FQDN", 1)
	case helo == strings.ToLower(a.Hostname()):
		v.add("HELO_IS_US", 3)
	}

	// Authentication.
	switch f.Auth.SPF {
	case "fail":
		v.add("SPF_FAIL", 3.5)
	case "softfail":
		v.add("SPF_SOFTFAIL", 1)
	}
	if f.Auth.DKIM == "fail" || f.Auth.DKIM == "permerror" {
		v.add("DKIM_INVALID", 1.5)
	}
	if f.Auth.DMARC == "fail" {
		switch f.Auth.Policy {
		case "reject":
			v.Reject = "message rejected by the sender domain's DMARC policy"
		case "quarantine":
			v.add("DMARC_QUARANTINE", 6)
		default:
			v.add("DMARC_FAIL", 1.5)
		}
	}
	if f.Auth.Aligned {
		v.add("AUTH_ALIGNED", -1)
	} else if f.OwnFrom {
		v.add("FROM_OWN_DOMAIN_UNAUTH", 5)
	}

	// Header sanity.
	h := f.Header
	if h.Get("Date") == "" {
		v.add("MISSING_DATE", 1)
	} else if d, err := parseMailDate(h.Get("Date")); err == nil && d.After(time.Now().Add(24*time.Hour)) {
		v.add("DATE_IN_FUTURE", 1.5)
	}
	if h.Get("Message-Id") == "" {
		v.add("MISSING_MESSAGE_ID", 1)
	}
	froms := h.Values("From")
	_, fromAddr := parseOneAddr(decodeHeader(h.Get("From")))
	switch {
	case len(froms) == 0 || fromAddr == "":
		v.add("FROM_INVALID", 3)
	case len(froms) > 1:
		v.add("FROM_MULTIPLE", 2)
	case displayNameSpoof(decodeHeader(froms[0]), fromAddr):
		v.add("FROM_DISPLAY_SPOOF", 2.5)
	}
	if subj := decodeHeader(h.Get("Subject")); shouting(subj) {
		v.add("SUBJ_ALL_CAPS", 1)
	}

	if name := executableAttachment(f.Content.Attachments); name != "" {
		if set.BlockExec {
			v.Reject = "executable attachments are not accepted (" + sanitizeHeaderValue(name) + ")"
		} else {
			v.add("EXECUTABLE_ATTACHMENT", 5)
		}
	}
	if v.Reject == "" && v.Score >= set.RejectScore {
		v.Reject = fmt.Sprintf("message looks like spam (score %.1f)", v.Score)
	}
	return v
}

// displayNameSpoof catches `"support@paypal.com" <x@evil.example>`: a display name that
// shows an address from another domain than the real one.
func displayNameSpoof(from, addr string) bool {
	_, realHost, _ := splitAddr(addr)
	name := from
	if i := strings.LastIndex(from, "<"); i >= 0 {
		name = from[:i]
	}
	for _, f := range strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '"' || r == '\'' || r == '(' || r == ')' || r == ',' }) {
		if _, host, ok := splitAddr(f); ok && strings.Contains(host, ".") && orgDomain(host) != orgDomain(realHost) {
			return true
		}
	}
	return false
}

func shouting(s string) bool {
	upper, letters := 0, 0
	for _, r := range s {
		if r >= 'a' && r <= 'z' {
			letters++
		} else if r >= 'A' && r <= 'Z' {
			letters++
			upper++
		}
	}
	return letters >= 12 && upper*10 >= letters*9
}

func parseMailDate(v string) (time.Time, error) { return mail.ParseDate(v) }
