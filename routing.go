package main

import (
	"database/sql"
	"errors"
	"net/mail"
	"strconv"
	"strings"
)

// splitAddr lower-cases and splits "local@host".
func splitAddr(addr string) (local, host string, ok bool) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	i := strings.LastIndex(addr, "@")
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return addr[:i], strings.TrimSuffix(addr[i+1:], "."), true
}

// patternCandidates lists the rule patterns that can match an address, most specific first:
// the address itself, then "@host", then "@parent" for each parent domain.
func patternCandidates(addr string) []string {
	local, host, ok := splitAddr(addr)
	if !ok {
		return nil
	}
	out := []string{local + "@" + host}
	for {
		out = append(out, "@"+host)
		i := strings.Index(host, ".")
		if i < 0 || !strings.Contains(host[i+1:], ".") {
			break
		}
		host = host[i+1:]
	}
	return out
}

// normalizePattern validates a rule pattern: "user@example.com" or "@sub.example.com"
// (a bare "sub.example.com" is accepted as the latter).
func normalizePattern(p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "", errMsg("routes.err_empty")
	}
	if !strings.Contains(p, "@") {
		p = "@" + p
	}
	i := strings.LastIndex(p, "@")
	host := p[i+1:]
	if !strings.Contains(host, ".") || strings.ContainsAny(p, " \t,;<>") || strings.Count(p, "@") != 1 {
		return "", errMsg("routes.err_pattern", "pattern", strconv.Quote(p))
	}
	return p, nil
}

// FindDomain returns the registered domain that covers host: the longest one that
// equals it or is a parent of it.
func (s *Store) FindDomain(host string) (*Domain, error) {
	host = strings.ToLower(host)
	for h := host; ; {
		d, err := scanDomain(s.db.QueryRow(`SELECT `+domainCols+` FROM domains WHERE name=?`, h))
		if err != nil || d != nil {
			return d, err
		}
		i := strings.Index(h, ".")
		if i < 0 {
			return nil, nil
		}
		h = h[i+1:]
	}
}

func (s *Store) matchRoute(addr string) (*Route, error) {
	for _, p := range patternCandidates(addr) {
		r := &Route{}
		err := s.db.QueryRow(`SELECT id, pattern, user_id, keep_owner_copy FROM routes WHERE pattern=?`, p).Scan(&r.ID, &r.Pattern, &r.UserID, &r.KeepOwnerCopy)
		if err == nil {
			return r, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return nil, nil
}

func (s *Store) MatchAutoReply(addr string) (*AutoReply, error) {
	for _, p := range patternCandidates(addr) {
		a := &AutoReply{}
		err := s.db.QueryRow(`SELECT id, pattern, enabled, subject, body, interval_hours FROM autoreplies WHERE pattern=?`, p).Scan(&a.ID, &a.Pattern, &a.Enabled, &a.Subject, &a.Body, &a.IntervalHours)
		if err == nil {
			if !a.Enabled {
				return nil, nil
			}
			return a, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return nil, nil
}

// Resolution says who receives mail for an address.
type Resolution struct {
	Domain *Domain
	Route  *Route
	Users  []int64
}

// Resolve returns nil when the address is not handled by this server. Without a rule,
// everything under a registered domain goes to the domain owner.
func (s *Store) Resolve(addr string) (*Resolution, error) {
	_, host, ok := splitAddr(addr)
	if !ok {
		return nil, nil
	}
	d, err := s.FindDomain(host)
	if err != nil || d == nil {
		return nil, err
	}
	route, err := s.matchRoute(addr)
	if err != nil {
		return nil, err
	}
	if route != nil && !strings.HasSuffix(strings.TrimPrefix(route.Pattern[strings.LastIndex(route.Pattern, "@")+1:], "."), d.Name) {
		route = nil // rule belongs to a broader, unregistered name
	}
	if route == nil {
		if host != d.Name && !d.IncludeSubdomains {
			return nil, nil
		}
		return &Resolution{Domain: d, Users: []int64{d.OwnerID}}, nil
	}
	res := &Resolution{Domain: d, Route: route, Users: []int64{route.UserID}}
	if route.KeepOwnerCopy && route.UserID != d.OwnerID {
		res.Users = append(res.Users, d.OwnerID)
	}
	return res, nil
}

// CanSendAs: the domain owner may use any address under the domain; others only the
// addresses routed to them.
func (s *Store) CanSendAs(u *User, addr string) bool {
	res, err := s.Resolve(addr)
	if err != nil || res == nil {
		return false
	}
	if res.Domain.OwnerID == u.ID {
		return true
	}
	return res.Route != nil && res.Route.UserID == u.ID
}

// parseOneAddr extracts the bare address from a header value like `Name <a@b>`.
func parseOneAddr(v string) (name, addr string) {
	a, err := mail.ParseAddress(v)
	if err != nil {
		if l, err2 := mail.ParseAddressList(v); err2 == nil && len(l) > 0 {
			return l[0].Name, strings.ToLower(l[0].Address)
		}
		return "", ""
	}
	return a.Name, strings.ToLower(a.Address)
}
