package main

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// guard bans addresses that attack the server, fail2ban-style but built in, and limits
// how many connections one address may hold.
//
// Offenses are counted per address (IPv4) or per /64 (IPv6, where one host controls a
// whole prefix). Crossing an offense's threshold bans the address for an hour; every
// repeat ban within 30 days lasts four times longer, up to 30 days. Bans are stored, so
// a restart does not forgive anyone, and are re-read every 30 seconds, so `domailm ban`
// run from a shell takes effect on the running server.
type guard struct {
	store *Store
	now   func() time.Time

	mu       sync.Mutex
	bans     map[string]banInfo
	offenses map[string][]offense
	conns    map[string]int
	allow    []*net.IPNet
	loaded   time.Time
}

type banInfo struct {
	Reason  string
	Expires int64 // unix seconds; 0 = until removed by hand
}

type offense struct {
	kind string
	at   time.Time
}

type offenseRule struct {
	max    int
	window time.Duration
	reason string
}

var offenseRules = map[string]offenseRule{
	"auth":  {10, 10 * time.Minute, "repeated failed logins"},
	"rcpt":  {15, time.Hour, "probing for addresses (unknown recipients)"},
	"relay": {3, time.Hour, "trying to relay mail through this server"},
	"spam":  {5, time.Hour, "sending mail rejected as spam"},
	"proto": {30, 10 * time.Minute, "abusing the SMTP protocol"},
}

const defaultManualReason = "banned by an administrator"

const (
	banBase = time.Hour
	banMax  = 30 * 24 * time.Hour
)

func newGuard(s *Store) *guard {
	g := &guard{store: s, now: time.Now, bans: map[string]banInfo{}, offenses: map[string][]offense{}, conns: map[string]int{}}
	g.reload()
	return g
}

// ipKey is the unit that is counted and banned.
func ipKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

// parseBanKey accepts an address or the /64 form and returns the canonical key.
func parseBanKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return ipKey(ip), nil
	}
	if ip, n, err := net.ParseCIDR(s); err == nil {
		if ones, _ := n.Mask.Size(); ip.To4() == nil && ones == 64 {
			return ipKey(ip), nil
		}
	}
	return "", fmt.Errorf("%q is not an IP address", s)
}

func (g *guard) reload() {
	allow := parseCIDRList(g.store.Get("ip_allowlist"))
	bans := map[string]banInfo{}
	rows, err := g.store.db.Query(`SELECT key, reason, expires_at FROM ip_bans WHERE expires_at=0 OR expires_at>?`, g.now().Unix())
	if err == nil {
		for rows.Next() {
			var k string
			var b banInfo
			if rows.Scan(&k, &b.Reason, &b.Expires) == nil {
				bans[k] = b
			}
		}
		rows.Close()
	}
	now := g.now()
	g.mu.Lock()
	g.allow, g.bans, g.loaded = allow, bans, now
	// Forget addresses whose last offense is older than any rule's window; otherwise a
	// wide scan, each address misbehaving once, would grow this map without bound.
	for k, list := range g.offenses {
		if len(list) == 0 || now.Sub(list[len(list)-1].at) >= time.Hour {
			delete(g.offenses, k)
		}
	}
	g.mu.Unlock()
}

func parseCIDRList(v string) []*net.IPNet {
	var out []*net.IPNet
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\r' || r == '\t' }) {
		if !strings.Contains(f, "/") {
			if ip := net.ParseIP(f); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if _, n, err := net.ParseCIDR(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// Allowed reports whether an address is exempt from bans and limits.
func (g *guard) Allowed(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, n := range g.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Banned reports whether an address is currently banned and why.
func (g *guard) Banned(ip net.IP) (bool, string) {
	if g.Allowed(ip) {
		return false, ""
	}
	key := ipKey(ip)
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.bans[key]
	if !ok {
		return false, ""
	}
	if b.Expires != 0 && b.Expires <= g.now().Unix() {
		delete(g.bans, key)
		return false, ""
	}
	return true, b.Reason
}

// Offense records misbehaviour and bans the address once the rule's threshold is
// crossed. It returns true when this offense caused a ban.
func (g *guard) Offense(ip net.IP, kind string) bool {
	rule, ok := offenseRules[kind]
	if !ok || g.Allowed(ip) {
		return false
	}
	key := ipKey(ip)
	now := g.now()
	g.mu.Lock()
	keep := g.offenses[key][:0]
	n := 0
	for _, o := range g.offenses[key] {
		if now.Sub(o.at) < time.Hour {
			keep = append(keep, o)
			if o.kind == kind && now.Sub(o.at) < rule.window {
				n++
			}
		}
	}
	keep = append(keep, offense{kind, now})
	g.offenses[key] = keep
	trip := n+1 >= rule.max
	if trip {
		delete(g.offenses, key)
	}
	g.mu.Unlock()
	if trip {
		g.ban(key, rule.reason, false)
	}
	return trip
}

// ban stores a ban, escalating its length with each repeat.
func (g *guard) ban(key, reason string, manual bool) {
	now := g.now()
	var count int
	var expires int64
	err := g.store.db.QueryRow(`SELECT count, expires_at FROM ip_bans WHERE key=?`, key).Scan(&count, &expires)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("ban %s: %v", key, err)
	}
	if expires != 0 && expires < now.Add(-30*24*time.Hour).Unix() {
		count = 0 // the last ban is long past; start over
	}
	dur := banBase
	for i := 0; i < count && dur < banMax; i++ {
		dur *= 4
	}
	if dur > banMax {
		dur = banMax
	}
	exp := now.Add(dur).Unix()
	if manual {
		exp = 0
	}
	_, err = g.store.db.Exec(`INSERT INTO ip_bans(key, reason, created_at, expires_at, count, manual) VALUES(?,?,?,?,1,?)
		ON CONFLICT(key) DO UPDATE SET reason=excluded.reason, created_at=excluded.created_at, expires_at=excluded.expires_at,
		count=ip_bans.count+1, manual=excluded.manual`, key, reason, now.Unix(), exp, b2i(manual))
	if err != nil {
		log.Printf("ban %s: %v", key, err)
	}
	g.mu.Lock()
	g.bans[key] = banInfo{Reason: reason, Expires: exp}
	g.mu.Unlock()
	if manual {
		log.Printf("banned %s by hand: %s", key, reason)
	} else {
		log.Printf("banned %s for %s: %s", key, dur, reason)
	}
}

// BanManual bans an address until it is removed.
func (g *guard) BanManual(addr, reason string) error {
	key, err := parseBanKey(addr)
	if err != nil {
		return err
	}
	if reason == "" {
		reason = defaultManualReason
	}
	g.ban(key, reason, true)
	return nil
}

func (g *guard) Unban(addr string) error {
	key, err := parseBanKey(addr)
	if err != nil {
		return err
	}
	// Expire rather than delete, so that the history still escalates the next ban.
	if _, err := g.store.db.Exec(`UPDATE ip_bans SET expires_at=?, manual=0 WHERE key=?`, g.now().Unix()-1, key); err != nil {
		return err
	}
	g.mu.Lock()
	delete(g.bans, key)
	delete(g.offenses, key)
	g.mu.Unlock()
	return nil
}

type BanRow struct {
	Key     string
	Reason  string
	Created time.Time
	Expires time.Time // zero = permanent
	Count   int
	Manual  bool
}

// Bans lists the bans in force.
func (s *Store) Bans() ([]BanRow, error) {
	rows, err := s.db.Query(`SELECT key, reason, created_at, expires_at, count, manual FROM ip_bans
		WHERE expires_at=0 OR expires_at>? ORDER BY created_at DESC`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BanRow
	for rows.Next() {
		var b BanRow
		var c, e int64
		if err := rows.Scan(&b.Key, &b.Reason, &c, &e, &b.Count, &b.Manual); err != nil {
			return nil, err
		}
		b.Created = time.Unix(c, 0)
		if e != 0 {
			b.Expires = time.Unix(e, 0)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PruneBans forgets bans that ended more than 30 days ago.
func (s *Store) PruneBans() {
	s.db.Exec(`DELETE FROM ip_bans WHERE expires_at<>0 AND expires_at<?`, time.Now().Add(-30*24*time.Hour).Unix())
}

// ---------- connection limits ----------

// listenerLimits caps simultaneous connections, so that a flood of slow clients cannot
// tie up memory and file descriptors.
type listenerLimits struct {
	perIP  int
	global int
	// Lines sent before closing a refused connection, so that well-behaved clients
	// understand they should come back later.
	tooMany, banned string
}

func (g *guard) Listener(ln net.Listener, lim listenerLimits) net.Listener {
	return &guardedListener{Listener: ln, g: g, lim: lim, sem: make(chan struct{}, lim.global)}
}

type guardedListener struct {
	net.Listener
	g   *guard
	lim listenerLimits
	sem chan struct{}
}

func (l *guardedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := addrIP(c.RemoteAddr())
		if banned, _ := l.g.Banned(ip); banned {
			refuse(c, l.lim.banned)
			continue
		}
		key := ipKey(ip)
		exempt := l.g.Allowed(ip)
		l.g.mu.Lock()
		over := !exempt && l.g.conns[key] >= l.lim.perIP
		if !over {
			l.g.conns[key]++
		}
		l.g.mu.Unlock()
		if over {
			refuse(c, l.lim.tooMany)
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			l.g.release(key)
			refuse(c, l.lim.tooMany)
			continue
		}
		return &guardedConn{Conn: c, release: func() { <-l.sem; l.g.release(key) }}, nil
	}
}

func (g *guard) release(key string) {
	g.mu.Lock()
	if g.conns[key]--; g.conns[key] <= 0 {
		delete(g.conns, key)
	}
	g.mu.Unlock()
}

func refuse(c net.Conn, line string) {
	if line != "" {
		c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		c.Write([]byte(line))
	}
	c.Close()
}

type guardedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *guardedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func addrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}
