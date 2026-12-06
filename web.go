package main

import (
	"crypto/tls"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const sessionCookie = "domailm_session"

// templates holds every page once per language: templates[lang][page].
var templates map[string]map[string]*template.Template

// localeFuncs are the template functions that depend on the language.
func localeFuncs(l *Locale) template.FuncMap {
	return template.FuncMap{
		"t":         l.tmpl,
		"lang":      func() string { return l.Tag },
		"languages": func() []*Locale { return languages },
		"fmtTime":   l.Time,
		"fullTime":  l.FullTime,
		"num": func(v any) string {
			switch n := v.(type) {
			case int:
				return l.Num(int64(n))
			case int64:
				return l.Num(n)
			case uint32:
				return l.Num(int64(n))
			}
			return fmt.Sprint(v)
		},
		"stored":    l.Stored,
		"list":      func(items []string) string { return strings.Join(items, l.T("fmt.list_sep")) },
		"boxLabel":  l.boxLabel,
		"banReason": l.banReason,
		"categoryLabel": func(id string) string {
			if k := categoryKey(id); k != "" {
				return l.T(k)
			}
			return ""
		},
	}
}

var funcs = template.FuncMap{
	"contains": strings.Contains,
	"boxIcon": func(name string) string {
		if i, ok := boxIcons[name]; ok {
			return i
		}
		return "folder"
	},
	// initial is the letter shown in a correspondent's avatar.
	"initial": func(names ...string) string {
		for _, n := range names {
			if n = strings.Trim(n, " \"'<"); n != "" {
				return strings.ToUpper(string([]rune(n)[:1]))
			}
		}
		return "?"
	},
	"size": func(v any) string {
		var n int64
		switch x := v.(type) {
		case int:
			n = int64(x)
		case int64:
			n = x
		case uint32:
			n = int64(x)
		}
		switch {
		case n >= 1<<40:
			return fmt.Sprintf("%.1f TB", float64(n)/(1<<40))
		case n >= 1<<30:
			return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
		case n > 1<<20:
			return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
		case n > 1<<10:
			return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
		}
		return fmt.Sprintf("%d B", n)
	},
}

var boxLabels = map[string]string{"INBOX": "box.inbox", "Sent": "box.sent", "Drafts": "box.drafts", "Junk": "box.junk",
	"Trash": "box.trash", "Archive": "box.archive", "Promotions": "box.promotions"}

var boxIcons = map[string]string{"INBOX": "inbox", "Sent": "sent", "Drafts": "drafts", "Junk": "junk",
	"Trash": "trash", "Archive": "archive", "Promotions": "promo"}

func urlQueryEscape(v string) string { return url.QueryEscape(v) }

// boxLabel is the name shown for a mailbox: translated for the standard ones.
func (l *Locale) boxLabel(name string) string {
	if k, ok := boxLabels[name]; ok {
		return l.T(k)
	}
	return name
}

func loadTemplates() {
	templates = map[string]map[string]*template.Template{}
	pages, _ := fs.Glob(templateFS, "templates/*.html")
	for _, l := range languages {
		set := map[string]*template.Template{}
		for _, p := range pages {
			name := strings.TrimSuffix(strings.TrimPrefix(p, "templates/"), ".html")
			if name == "layout" {
				continue
			}
			set[name] = template.Must(template.New("layout.html").Funcs(funcs).Funcs(localeFuncs(l)).ParseFS(templateFS, "templates/layout.html", p))
		}
		templates[l.Tag] = set
	}
}

// reqCtx carries the signed-in user, if any, and the language through a request.
type reqCtx struct {
	User *User
	Via  string  // how the session was created: "password" or "oidc"
	L    *Locale // the language of the response
}

// T returns a message in the request's language.
func (c *reqCtx) T(key string, args ...any) string { return c.L.T(key, args...) }

// guest is the context of a request from someone who is not signed in.
func (a *App) guest(r *http.Request) *reqCtx {
	return &reqCtx{L: a.requestLocale(r, nil)}
}

type boxView struct {
	Name   string
	Unseen int
}

type pageData struct {
	Title string
	User  *User
	Nav   string
	Boxes []boxView
	// AddrAlerts is the number of the user's addresses with unreviewed unexpected senders.
	AddrAlerts int
	Flash      string
	Error      string
	D          any
}

// fromTrustedProxy reports whether the request came through a configured reverse proxy,
// whose X-Forwarded-* headers can then be believed. Without -trusted-proxy they are
// ignored: anyone can send them.
func (a *App) fromTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, n := range a.cfg.TrustedProxies {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *App) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return a.fromTrustedProxy(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (a *App) setFlash(w http.ResponseWriter, kind, msg string) {
	http.SetCookie(w, &http.Cookie{Name: "domailm_flash", Value: url.QueryEscape(kind + "|" + msg), Path: "/", MaxAge: 30, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (a *App) render(w http.ResponseWriter, r *http.Request, c *reqCtx, name string, pd *pageData) {
	if c.User != nil {
		pd.User = c.User
		if mbs, err := a.store.Mailboxes(c.User.ID); err == nil {
			for _, mb := range mbs {
				pd.Boxes = append(pd.Boxes, boxView{Name: mb.Name, Unseen: a.store.Counts(mb.ID).Unseen})
			}
		}
		if book, err := a.store.AddressBook(c.User); err == nil {
			pd.AddrAlerts = alertCount(book)
		}
	}
	if ck, err := r.Cookie("domailm_flash"); err == nil {
		if v, err := url.QueryUnescape(ck.Value); err == nil {
			kind, msg, _ := strings.Cut(v, "|")
			if kind == "err" {
				pd.Error = msg
			} else {
				pd.Flash = msg
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "domailm_flash", Path: "/", MaxAge: -1})
	}
	t, ok := templates[c.L.Tag][name]
	if !ok {
		http.Error(w, "template not found: "+name, 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; frame-src 'self'; frame-ancestors 'self'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Language", c.L.Tag)
	w.Header().Add("Vary", "Accept-Language, Cookie")
	if err := t.Execute(w, pd); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

type handler func(w http.ResponseWriter, r *http.Request, c *reqCtx)

func (a *App) currentUser(r *http.Request) *reqCtx {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	u, via, err := a.store.SessionUser(ck.Value)
	if err != nil || u == nil {
		return nil
	}
	return &reqCtx{User: u, Via: via, L: a.requestLocale(r, u)}
}

func (a *App) auth(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.store.CountUsers() == 0 {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		c := a.currentUser(r)
		if c == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, c)
	}
}

func (a *App) admin(h handler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, c *reqCtx) {
		if !c.User.IsAdmin {
			http.Error(w, c.T("err.admin_only"), http.StatusForbidden)
			return
		}
		h(w, r, c)
	})
}

func (a *App) startSession(w http.ResponseWriter, r *http.Request, u *User, via string) error {
	tok, err := a.store.CreateSession(u.ID, via, 30*24*time.Hour)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", MaxAge: 30 * 24 * 3600,
		HttpOnly: true, Secure: a.isHTTPS(r), SameSite: http.SameSiteLaxMode})
	return nil
}

// clientIP is the address of the browser. Behind a trusted proxy it is the last
// address in X-Forwarded-For that is not itself a trusted proxy.
func (a *App) clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if !a.fromTrustedProxy(r) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := net.ParseIP(strings.TrimSpace(hops[i]))
		if h == nil {
			break
		}
		trusted := false
		for _, n := range a.cfg.TrustedProxies {
			if n.Contains(h) {
				trusted = true
				break
			}
		}
		if !trusted {
			return h
		}
		ip = h
	}
	return ip
}

func formID(r *http.Request, key string) int64 {
	v := r.PathValue(key)
	if v == "" {
		v = r.FormValue(key)
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func (a *App) routes() http.Handler {
	loadTemplates()
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /setup", a.handleSetupForm)
	mux.HandleFunc("POST /setup", a.handleSetup)
	mux.HandleFunc("GET /login", a.handleLoginForm)
	mux.HandleFunc("POST /login", a.handleLogin)
	mux.HandleFunc("POST /logout", a.handleLogout)
	mux.HandleFunc("POST /lang", a.handleLang)
	mux.HandleFunc("GET /auth/oidc/start", a.handleOIDCStart)
	mux.HandleFunc("GET /auth/oidc/callback", a.handleOIDCCallback)

	mux.HandleFunc("GET /{$}", a.auth(func(w http.ResponseWriter, r *http.Request, c *reqCtx) {
		http.Redirect(w, r, "/mail?box=INBOX", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /mail", a.auth(a.handleMailList))
	mux.HandleFunc("GET /mail/view", a.auth(a.handleMailView))
	mux.HandleFunc("GET /mail/html", a.auth(a.handleMailHTML))
	mux.HandleFunc("GET /mail/raw", a.auth(a.handleMailRaw))
	mux.HandleFunc("GET /mail/attachment", a.auth(a.handleAttachment))
	mux.HandleFunc("POST /mail/action", a.auth(a.handleMailAction))
	mux.HandleFunc("GET /compose", a.auth(a.handleCompose))
	mux.HandleFunc("POST /send", a.auth(a.handleSend))

	mux.HandleFunc("GET /addresses", a.auth(a.handleAddresses))
	mux.HandleFunc("GET /addresses/view", a.auth(a.handleAddressView))
	mux.HandleFunc("POST /addresses/sender", a.auth(a.handleAddressSender))
	mux.HandleFunc("POST /addresses/open", a.auth(a.handleAddressOpen))

	mux.HandleFunc("GET /settings", a.auth(a.handleSettings))
	mux.HandleFunc("POST /settings/account", a.auth(a.handleSettingsAccount))
	mux.HandleFunc("POST /settings/password", a.auth(a.handleSettingsPassword))
	mux.HandleFunc("POST /settings/app-passwords", a.auth(a.handleAppPasswordCreate))
	mux.HandleFunc("POST /settings/app-passwords/delete", a.auth(a.handleAppPasswordDelete))
	mux.HandleFunc("POST /settings/oidc-unlink", a.auth(a.handleOIDCUnlink))

	mux.HandleFunc("GET /admin/domains", a.admin(a.handleDomains))
	mux.HandleFunc("POST /admin/domains", a.admin(a.handleDomainCreate))
	mux.HandleFunc("GET /admin/domains/{id}", a.admin(a.handleDomainDNS))
	mux.HandleFunc("POST /admin/domains/{id}/update", a.admin(a.handleDomainUpdate))
	mux.HandleFunc("POST /admin/domains/{id}/delete", a.admin(a.handleDomainDelete))
	mux.HandleFunc("GET /admin/users", a.admin(a.handleUsers))
	mux.HandleFunc("POST /admin/users", a.admin(a.handleUserCreate))
	mux.HandleFunc("POST /admin/users/{id}/update", a.admin(a.handleUserUpdate))
	mux.HandleFunc("POST /admin/users/{id}/delete", a.admin(a.handleUserDelete))
	mux.HandleFunc("GET /admin/routes", a.admin(a.handleRoutes))
	mux.HandleFunc("POST /admin/routes", a.admin(a.handleRouteCreate))
	mux.HandleFunc("POST /admin/routes/{id}/delete", a.admin(a.handleRouteDelete))
	mux.HandleFunc("GET /admin/autoreply", a.admin(a.handleAutoReplies))
	mux.HandleFunc("POST /admin/autoreply", a.admin(a.handleAutoReplySave))
	mux.HandleFunc("POST /admin/autoreply/{id}/delete", a.admin(a.handleAutoReplyDelete))
	mux.HandleFunc("GET /admin/ai", a.admin(a.handleAI))
	mux.HandleFunc("POST /admin/ai", a.admin(a.handleAISave))
	mux.HandleFunc("POST /admin/ai/test", a.admin(a.handleAITest))
	mux.HandleFunc("POST /admin/ai/exceptions", a.admin(a.handleAIExceptionCreate))
	mux.HandleFunc("POST /admin/ai/exceptions/{id}/delete", a.admin(a.handleAIExceptionDelete))
	mux.HandleFunc("GET /admin/oidc", a.admin(a.handleOIDCSettings))
	mux.HandleFunc("POST /admin/oidc", a.admin(a.handleOIDCSave))
	mux.HandleFunc("GET /admin/system", a.admin(a.handleSystem))
	mux.HandleFunc("POST /admin/system", a.admin(a.handleSystemSave))
	mux.HandleFunc("GET /admin/queue", a.admin(a.handleQueue))
	mux.HandleFunc("GET /admin/security", a.admin(a.handleSecurity))
	mux.HandleFunc("POST /admin/security", a.admin(a.handleSecuritySave))
	mux.HandleFunc("POST /admin/security/ban", a.admin(a.handleBanAdd))
	mux.HandleFunc("POST /admin/security/unban", a.admin(a.handleBanRemove))
	mux.HandleFunc("POST /admin/security/senders", a.admin(a.handleSenderBlockAdd))
	mux.HandleFunc("POST /admin/security/senders/{id}/delete", a.admin(a.handleSenderBlockDelete))
	mux.HandleFunc("GET /admin/storage", a.admin(a.handleStorage))

	// MTA-STS policy for our domains, served on https://mta-sts.<domain>/.
	mux.HandleFunc("GET /.well-known/mta-sts.txt", a.handleMTASTS)

	// Reject state-changing requests that come from another site.
	return http.NewCrossOriginProtection().Handler(mux)
}

func (a *App) startWeb(errc chan<- error) {
	h := a.routes()
	if a.cfg.HTTPSAddr == "off" {
		srv := a.httpServer(a.cfg.HTTPAddr, h)
		go func() { errc <- fmt.Errorf("HTTP %s: %w", srv.Addr, srv.ListenAndServe()) }()
		return
	}
	// HTTPS serves the app; plain HTTP only answers ACME challenges and redirects.
	redirect := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if _, port, _ := net.SplitHostPort(a.cfg.HTTPSAddr); port != "443" {
			host = net.JoinHostPort(host, port)
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	}))
	if a.tls.acm != nil {
		redirect = a.tls.acm.HTTPHandler(redirect)
	}
	plain := a.httpServer(a.cfg.HTTPAddr, redirect)
	go func() { errc <- fmt.Errorf("HTTP %s: %w", plain.Addr, plain.ListenAndServe()) }()

	srv := a.httpServer(a.cfg.HTTPSAddr, h)
	srv.TLSConfig = a.tls.HTTPSConfig()
	go func() {
		ln, err := tls.Listen("tcp", srv.Addr, srv.TLSConfig)
		if err != nil {
			errc <- fmt.Errorf("HTTPS %s: %w", srv.Addr, err)
			return
		}
		errc <- fmt.Errorf("HTTPS %s: %w", srv.Addr, srv.Serve(ln))
	}()
}

// httpServer sets timeouts so that slow or idle clients cannot hold connections open
// forever. Writes may take long: attachments and raw messages can be large.
func (a *App) httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

// ---------- first-run setup ----------

// guessPublicIP returns this machine's outbound address when it is a public one.
func guessPublicIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			return ip.String()
		}
	}
	conn, err := net.Dial("udp4", "192.0.2.1:9") // no packet is sent; this only picks a route
	if err != nil {
		return ""
	}
	defer conn.Close()
	ip := conn.LocalAddr().(*net.UDPAddr).IP
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return ""
	}
	return ip.String()
}

func (a *App) setupAllowed(r *http.Request) bool {
	tok := a.store.Get("setup_token")
	return a.store.CountUsers() == 0 && tok != "" && r.FormValue("token") == tok
}

func (a *App) handleSetupForm(w http.ResponseWriter, r *http.Request) {
	if a.store.CountUsers() > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	c := a.guest(r)
	if !a.setupAllowed(r) {
		a.render(w, r, c, "setup", &pageData{Title: c.T("setup.title"), D: map[string]any{"NeedToken": true}})
		return
	}
	a.render(w, r, c, "setup", &pageData{Title: c.T("setup.title"), D: map[string]any{
		"Token": r.FormValue("token"), "IP": guessPublicIP(r), "Sub": true,
	}})
}

func (a *App) handleSetup(w http.ResponseWriter, r *http.Request) {
	c := a.guest(r)
	if !a.setupAllowed(r) {
		http.Error(w, c.T("err.setup_link_invalid"), http.StatusForbidden)
		return
	}
	f := map[string]any{
		"Token": r.FormValue("token"), "Username": strings.TrimSpace(r.FormValue("username")),
		"DisplayName": strings.TrimSpace(r.FormValue("display_name")),
		"Domain":      strings.ToLower(strings.TrimSpace(r.FormValue("domain"))),
		"Hostname":    strings.ToLower(strings.TrimSpace(r.FormValue("hostname"))),
		"IP":          strings.TrimSpace(r.FormValue("ipv4")), "Sub": r.FormValue("include_subdomains") == "1",
	}
	fail := func(msg string) {
		a.render(w, r, c, "setup", &pageData{Title: c.T("setup.title"), Error: msg, D: f})
	}
	username, domain, hostname, ip := f["Username"].(string), f["Domain"].(string), f["Hostname"].(string), f["IP"].(string)
	password := r.FormValue("password")
	switch {
	case username == "" || strings.ContainsAny(username, " @"):
		fail(c.T("err.username_invalid"))
		return
	case len(password) < 10:
		fail(c.T("err.password_short"))
		return
	case !validDomain(domain):
		fail(c.T("err.domain_invalid"))
		return
	case ip != "" && net.ParseIP(ip) == nil:
		fail(c.T("err.ip_invalid"))
		return
	}
	if hostname == "" {
		hostname = "mail." + domain
	}
	if !validDomain(hostname) {
		fail(c.T("err.hostname_invalid"))
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	u := &User{Username: username, DisplayName: f["DisplayName"].(string), DefaultAddress: username + "@" + domain, PasswordHash: string(hash), IsAdmin: true}
	if err := a.store.CreateUser(u); err != nil {
		fail(c.T("setup.err_create_admin", "err", err))
		return
	}
	d, err := a.createDomain(domain, u.ID, f["Sub"].(bool))
	if err != nil {
		fail(c.T("setup.err_add_domain", "err", err))
		return
	}
	a.store.Set("hostname", hostname)
	a.store.Set("public_ipv4", ip)
	a.store.Set("setup_token", "")
	a.startSession(w, r, u, "password")
	a.setFlash(w, "ok", c.T("setup.done"))
	http.Redirect(w, r, fmt.Sprintf("/admin/domains/%d", d.ID), http.StatusSeeOther)
}

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (a *App) createDomain(name string, ownerID int64, includeSub bool) (*Domain, error) {
	key, err := generateDKIMKey()
	if err != nil {
		return nil, err
	}
	d := &Domain{Name: name, OwnerID: ownerID, IncludeSubdomains: includeSub, DKIMSelector: "domailm" + time.Now().Format("2006"), DKIMKeyPEM: key}
	return d, a.store.CreateDomain(d)
}

// ---------- login ----------

func (a *App) localLoginEnabled() bool {
	return !(a.store.Get("local_login_disabled") == "1" && a.oidcConfigured())
}

func (a *App) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if a.store.CountUsers() == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	c := a.guest(r)
	a.render(w, r, c, "login", &pageData{Title: c.T("login.title"), D: map[string]any{
		"Local": a.localLoginEnabled(), "OIDC": a.oidcConfigured(), "OIDCName": a.store.GetDefault("oidc_name", "SSO"),
	}})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	c := a.guest(r)
	fail := func(msg string) {
		a.setFlash(w, "err", msg)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
	if !a.localLoginEnabled() {
		fail(c.T("login.err_local_disabled"))
		return
	}
	if banned, _ := a.guard.Banned(ip); banned {
		fail(c.T("login.err_banned"))
		return
	}
	u, _ := a.store.UserByLogin(strings.TrimSpace(r.FormValue("username")))
	if u == nil || u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(r.FormValue("password"))) != nil {
		if a.guard.Offense(ip, "auth") {
			fail(c.T("login.err_now_banned"))
			return
		}
		fail(c.T("login.err_wrong"))
		return
	}
	a.startSession(w, r, u, "password")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		a.store.DeleteSession(ck.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
