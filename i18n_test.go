package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"text/template/parse"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var placeholderRe = regexp.MustCompile(`\{[a-z_]+\}`)

func placeholders(s string) []string {
	p := placeholderRe.FindAllString(s, -1)
	sort.Strings(p)
	return slices.Compact(p)
}

// templateKeys returns the message IDs that templates pass to t as string constants.
func templateKeys(t *testing.T) map[string]bool {
	t.Helper()
	// The parser only checks that functions exist.
	dummy := map[string]any{}
	for _, k := range strings.Fields("and or not len index slice printf print println html js urlquery call eq ne lt le gt ge") {
		dummy[k] = true
	}
	for k := range funcs {
		dummy[k] = true
	}
	for k := range localeFuncs(locales[defaultLang]) {
		dummy[k] = true
	}
	keys := map[string]bool{}
	var walk func(n parse.Node)
	walk = func(n parse.Node) {
		switch n := n.(type) {
		case *parse.ListNode:
			if n != nil {
				for _, c := range n.Nodes {
					walk(c)
				}
			}
		case *parse.ActionNode:
			walk(n.Pipe)
		case *parse.PipeNode:
			if n == nil {
				return
			}
			for _, c := range n.Cmds {
				walk(c)
			}
		case *parse.CommandNode:
			if len(n.Args) >= 2 {
				if id, ok := n.Args[0].(*parse.IdentifierNode); ok && id.Ident == "t" {
					if s, ok := n.Args[1].(*parse.StringNode); ok {
						keys[s.Text] = true
					}
				}
			}
			for _, a := range n.Args {
				walk(a)
			}
		case *parse.IfNode:
			walk(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.RangeNode:
			walk(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.WithNode:
			walk(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.TemplateNode:
			walk(n.Pipe)
		}
	}
	pages, _ := fs.Glob(templateFS, "templates/*.html")
	for _, p := range pages {
		src, _ := templateFS.ReadFile(p)
		trees, err := parse.Parse(p, string(src), "{{", "}}", dummy)
		if err != nil {
			t.Fatal(err)
		}
		for _, tree := range trees {
			walk(tree.Root)
		}
	}
	return keys
}

// goLiterals returns every string literal in the package's non-test Go files.
func goLiterals(t *testing.T) map[string]bool {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	lits := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING {
				if s, err := strconv.Unquote(b.Value); err == nil {
					lits[s] = true
				}
			}
			return true
		})
	}
	return lits
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`)

func TestCatalogComplete(t *testing.T) {
	en := locales[defaultLang]
	if len(languages) < 2 || locales["zh-CN"] == nil {
		t.Fatalf("languages: %v", languages)
	}
	namespaces := map[string]bool{}
	for k := range en.msgs {
		ns, _, _ := strings.Cut(k, ".")
		namespaces[ns] = true
	}

	// Every language has every message, with the same placeholders and kind of content.
	for _, l := range languages {
		if l.Name == "" {
			t.Errorf("%s: no lang.name", l.Tag)
		}
		for k := range en.msgs {
			if _, ok := l.msgs[k]; !ok {
				t.Errorf("%s: missing %s", l.Tag, k)
			}
		}
		for k, m := range l.msgs {
			ref, ok := en.msgs[k]
			if !ok {
				t.Errorf("%s: %s is not in %s", l.Tag, k, en.Tag)
				continue
			}
			if got, want := placeholders(m.other), placeholders(ref.other); !slices.Equal(got, want) {
				t.Errorf("%s: %s has placeholders %v, %s has %v", l.Tag, k, got, en.Tag, want)
			}
			for _, p := range placeholders(m.one) {
				if !slices.Contains(placeholders(m.other), p) {
					t.Errorf("%s: %s: placeholder %s only in the one form", l.Tag, k, p)
				}
			}
			html := strings.HasSuffix(k, "_html")
			for _, s := range []string{m.one, m.other} {
				if !html && strings.Contains(s, "<") {
					t.Errorf("%s: %s contains markup but its ID does not end in _html: %q", l.Tag, k, s)
				}
				if strings.TrimSpace(s) != s && !strings.HasPrefix(k, "fmt.") && k != "mail.indexing" && k != "ai.result.took" {
					t.Errorf("%s: %s has leading or trailing space: %q", l.Tag, k, s)
				}
			}
		}
	}

	// Every message used exists, and every message exists for a reason.
	used := templateKeys(t)
	for k := range used {
		if _, ok := en.msgs[k]; !ok {
			t.Errorf("template uses unknown message %q", k)
		}
	}
	notKeys := map[string]bool{"dns.google": true, "dns.quad9.net": true} // host names
	for s := range goLiterals(t) {
		ns, _, _ := strings.Cut(s, ".")
		if !keyRe.MatchString(s) || !namespaces[ns] || notKeys[s] {
			continue
		}
		if _, ok := en.msgs[s]; !ok {
			t.Errorf("Go code uses unknown message %q", s)
		}
		used[s] = true
	}
	for k := range en.msgs {
		if !used[k] {
			t.Errorf("message %s is never used", k)
		}
	}
}

func TestLocaleFormat(t *testing.T) {
	en, zh := locales["en"], locales["zh-CN"]
	if got := en.T("common.messages", "n", 1); got != "1 message" {
		t.Errorf("one: %q", got)
	}
	if got := en.T("common.messages", "n", en.Num(12345)); got != "12,345 messages" {
		t.Errorf("other: %q", got)
	}
	if got := zh.T("common.messages", "n", 1); got != "1 封" {
		t.Errorf("zh: %q", got)
	}
	if got := zh.T("no.such.key"); got != "no.such.key" {
		t.Errorf("missing key: %q", got)
	}
	if got := en.T("login.sso", "name", "{name}"); got != "Sign in with {name}" {
		t.Errorf("placeholder in a value: %q", got)
	}
	if got := zh.Err(errMsg("routes.err_unknown_domain", "domain", "x.example")); got != "x.example 不在已添加的域名之下，请先添加域名" {
		t.Errorf("Err: %q", got)
	}
	if got := errMsg("routes.err_unknown_domain", "domain", "x.example").Error(); !strings.HasPrefix(got, "x.example is not") {
		t.Errorf("Error: %q", got)
	}
	s := storedMsg("reason.sender_exception", "sender", "@brand.example")
	if got := zh.Stored(s); got != "例外规则：发件人 @brand.example，未经 AI 分类" {
		t.Errorf("Stored: %q", got)
	}
	if got := en.Stored("plain text from an older version"); got != "plain text from an older version" {
		t.Errorf("Stored plain: %q", got)
	}
	d := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	if got := en.Time(d); got != "Mar 4, 2025" {
		t.Errorf("en Time: %q", got)
	}
	if got := zh.Time(d); got != "2025-03-04" {
		t.Errorf("zh Time: %q", got)
	}
	if got := en.Num(-1234567); got != "-1,234,567" {
		t.Errorf("Num: %q", got)
	}
}

// TestLocaleHTMLEscaping checks that values filled into a markup message are escaped
// and the message's own markup is kept.
func TestLocaleHTMLEscaping(t *testing.T) {
	v, err := locales["en"].tmpl("mail.check.unverified_html", "domain", `<b>x</b>`)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := v.(template.HTML); !ok || !strings.Contains(string(h), `<span class="addr">&lt;b&gt;x&lt;/b&gt;</span>`) {
		t.Errorf("got %#v", v)
	}
	if _, err := locales["en"].tmpl("common.save", "n"); err == nil {
		t.Error("odd number of arguments accepted")
	}
}

func TestParseAcceptLanguage(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"", "en"},
		{"zh-CN,zh;q=0.9,en;q=0.8", "zh-CN"},
		{"en-GB,en;q=0.9,zh-CN;q=0.8", "en"},
		{"fr-FR,fr;q=0.9,zh-TW;q=0.5", "zh-CN"},
		{"zh-Hant", "zh-CN"},
		{"de", "en"},
		{"en;q=0.1, zh;q=0.5", "zh-CN"},
		{"zh;q=0, en", "en"},
		{"zh;q=abc, en;q=0.2", "en"},
		{"*", "en"},
		{strings.Repeat("xx,", 10000) + "zh", "en"}, // only the first entries count
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Language", c.header)
		if got := acceptLocale(r).Tag; got != c.want {
			t.Errorf("%.40q: got %s, want %s", c.header, got, c.want)
		}
	}
}

// webClient is a browser-like client for the test server: it keeps cookies, does not
// follow redirects, and sends the given Accept-Language.
type webClient struct {
	t      *testing.T
	srv    *httptest.Server
	c      *http.Client
	accept string
}

func newWebClient(t *testing.T, srv *httptest.Server, accept string) *webClient {
	jar, _ := cookiejar.New(nil)
	return &webClient{t: t, srv: srv, accept: accept, c: &http.Client{Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (w *webClient) do(method, path string, form url.Values) (*http.Response, string) {
	w.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, w.srv.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if w.accept != "" {
		req.Header.Set("Accept-Language", w.accept)
	}
	resp, err := w.c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (w *webClient) get(path string) string {
	w.t.Helper()
	resp, body := w.do("GET", path, nil)
	if resp.StatusCode != 200 {
		w.t.Fatalf("GET %s: %s", path, resp.Status)
	}
	return body
}

func (w *webClient) cookie(name string) string {
	u, _ := url.Parse(w.srv.URL)
	for _, c := range w.c.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (w *webClient) setCookie(name, value string) {
	u, _ := url.Parse(w.srv.URL)
	w.c.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

func (w *webClient) login(user, password string) {
	w.t.Helper()
	resp, _ := w.do("POST", "/login", url.Values{"username": {user}, "password": {password}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" || w.cookie(sessionCookie) == "" {
		w.t.Fatalf("login: %s %s", resp.Status, resp.Header.Get("Location"))
	}
}

func htmlLang(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`<html lang="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no <html lang> in %.200s", body)
	}
	return m[1]
}

func TestLanguageSelection(t *testing.T) {
	app := newTestApp(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	u := mustUser(t, app, &User{Username: "sam", PasswordHash: string(hash), IsAdmin: true})
	srv := httptest.NewServer(app.routes())
	defer srv.Close()

	// Signed out: Accept-Language, then English.
	for accept, want := range map[string]string{"": "en", "de-DE,de;q=0.9": "en", "zh-CN,zh;q=0.9,en;q=0.8": "zh-CN", "zh-TW": "zh-CN", "en-US,en": "en"} {
		w := newWebClient(t, srv, accept)
		body := w.get("/login")
		if got := htmlLang(t, body); got != want {
			t.Errorf("Accept-Language %q: lang %s, want %s", accept, got, want)
		}
		heading := map[string]string{"en": "Sign in to Domailm", "zh-CN": "登录 Domailm"}[want]
		if !strings.Contains(body, heading) {
			t.Errorf("Accept-Language %q: no %q", accept, heading)
		}
	}

	// The switcher on the sign-in page sets a cookie that beats Accept-Language.
	w := newWebClient(t, srv, "en-US,en")
	resp, _ := w.do("POST", "/lang", url.Values{"lang": {"zh-CN"}, "next": {"/login"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("POST /lang: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	if w.cookie(langCookie) != "zh-CN" {
		t.Fatalf("cookie %q", w.cookie(langCookie))
	}
	if got := htmlLang(t, w.get("/login")); got != "zh-CN" {
		t.Errorf("after switching: %s", got)
	}
	// Messages produced by handlers follow it too.
	resp, _ = w.do("POST", "/login", url.Values{"username": {"sam"}, "password": {"wrong password"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.Status)
	}
	if body := w.get("/login"); !strings.Contains(body, "用户名或密码不对") {
		t.Error("failed sign-in not reported in Chinese")
	}
	// An unknown language is refused, and next must stay on this site.
	if resp, _ := w.do("POST", "/lang", url.Values{"lang": {"xx"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown language: %s", resp.Status)
	}
	for _, next := range []string{"//evil.example/", "https://evil.example/", `/\evil.example`, ""} {
		resp, _ := w.do("POST", "/lang", url.Values{"lang": {"en"}, "next": {next}})
		if loc := resp.Header.Get("Location"); loc != "/" {
			t.Errorf("next %q: redirected to %q", next, loc)
		}
	}
	// A garbage cookie is ignored.
	w.setCookie(langCookie, "../../etc")
	if got := htmlLang(t, w.get("/login")); got != "en" {
		t.Errorf("garbage cookie: %s", got)
	}

	// Signed in without a preference: the cookie, then Accept-Language.
	w = newWebClient(t, srv, "zh-CN")
	w.login("sam", "correct horse")
	if got := htmlLang(t, w.get("/settings")); got != "zh-CN" {
		t.Errorf("signed in, Accept-Language zh: %s", got)
	}
	w.setCookie(langCookie, "en")
	if got := htmlLang(t, w.get("/settings")); got != "en" {
		t.Errorf("signed in, cookie en: %s", got)
	}

	// The settings page saves a preference, which beats the cookie and the browser.
	resp, _ = w.do("POST", "/lang", url.Values{"lang": {"zh-CN"}, "next": {"/settings#language"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/settings#language" {
		t.Fatalf("POST /lang signed in: %s %s", resp.Status, resp.Header.Get("Location"))
	}
	if got, _ := app.store.UserByID(u.ID); got.Lang != "zh-CN" {
		t.Fatalf("preference %q", got.Lang)
	}
	w.setCookie(langCookie, "en")
	w.accept = "en"
	body := w.get("/settings")
	if got := htmlLang(t, body); got != "zh-CN" {
		t.Errorf("preference zh-CN, cookie and browser en: %s", got)
	}
	if !strings.Contains(body, "语言已保存") {
		t.Error("no confirmation in the new language")
	}
	if !strings.Contains(body, `<option value="zh-CN" lang="zh-CN" selected>简体中文</option>`) {
		t.Error("preference not selected in the settings form")
	}
	// Following the browser again clears both the preference and the cookie.
	w.do("POST", "/lang", url.Values{"lang": {""}, "next": {"/settings"}})
	if got, _ := app.store.UserByID(u.ID); got.Lang != "" {
		t.Errorf("preference %q after choosing the browser's language", got.Lang)
	}
	if c := w.cookie(langCookie); c != "" {
		t.Errorf("cookie %q after choosing the browser's language", c)
	}
	if got := htmlLang(t, w.get("/settings")); got != "en" {
		t.Errorf("following the browser (en): %s", got)
	}
}

const englishMessage = "From: Alice <alice@sender.example>\r\nTo: shop@example.com\r\n" +
	"Subject: Invoice for March\r\nDate: Mon, 02 Mar 2026 10:00:00 +0000\r\nMessage-ID: <m2@sender.example>\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n\r\nHello, the invoice is attached.\r\n"

// TestPagesRender renders every page in every language and checks that it is complete,
// in the right language, and has no unfilled placeholders or untranslated IDs.
func TestPagesRender(t *testing.T) {
	app := newTestApp(t)
	app.cfg.DNSServers = "127.0.0.1:9" // nothing listens: DNS checks fail at once, offline
	app.cfg.Port25Probe = "127.0.0.1:9"
	owner, _ := setupDomain(t, app)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	owner.PasswordHash = string(hash)
	owner.DefaultAddress = "owner@example.com"
	app.store.UpdateUser(owner)
	deliverLocal(t, app, englishMessage, "shop@example.com")
	_, msgs := inbox(t, app, owner)
	if len(msgs) != 1 {
		t.Fatalf("%d messages", len(msgs))
	}
	// Make the message look like it came from outside, to a tracked address given to
	// someone else, so the sender check and the AI facts show.
	app.store.db.Exec(`UPDATE messages SET auth='spf=pass dkim=pass align=pass', category='promotion', ai_reason=? WHERE id=?`,
		storedMsg("reason.sender_exception", "sender", "@sender.example"), msgs[0].ID)
	app.store.RecordAddressSender(owner.ID, "shop@example.com", "first.example", true, time.Now().Add(-time.Hour))
	app.store.RecordAddressSender(owner.ID, "shop@example.com", "sender.example", true, time.Now())
	app.store.CreateAppPassword(owner.ID, "Laptop")
	app.store.SaveAutoReply(&AutoReply{Pattern: "@example.com", Enabled: true, Body: "Thanks", IntervalHours: 24})
	app.guard.BanManual("203.0.113.7", "")
	app.store.AddSenderBlock("@spam.example")

	srv := httptest.NewServer(app.routes())
	defer srv.Close()
	id := strconv.FormatInt(msgs[0].ID, 10)
	ds, _ := app.store.Domains()
	dom := ds[0]
	pages := []string{"/mail?box=INBOX", "/mail?box=INBOX&q=nothing", "/mail?box=Sent", "/mail/view?id=" + id,
		"/compose", "/compose?reply=" + id, "/compose?forward=" + id, "/addresses", "/addresses/view?addr=shop@example.com",
		"/settings", "/admin/domains", "/admin/domains/" + strconv.FormatInt(dom.ID, 10), "/admin/users", "/admin/routes",
		"/admin/autoreply", "/admin/ai", "/admin/oidc", "/admin/security", "/admin/queue", "/admin/storage", "/admin/system"}
	idRe := regexp.MustCompile(`\b(` + strings.Join(func() []string {
		var ns []string
		seen := map[string]bool{}
		for k := range locales[defaultLang].msgs {
			n, _, _ := strings.Cut(k, ".")
			if !seen[n] && n != "mail" { // "mail." also starts host names
				seen[n] = true
				ns = append(ns, n)
			}
		}
		return ns
	}(), "|") + `)\.[a-z_]+(\.[a-z_]+)*\b`)
	for _, l := range languages {
		w := newWebClient(t, srv, l.Tag)
		checkPage(t, idRe, l, "/login", w.get("/login"))
		w.login("owner", "correct horse")
		for _, p := range pages {
			checkPage(t, idRe, l, p, w.get(p))
		}
		// Text stored in the database and the sender check are shown in this language.
		view := w.get("/mail/view?id=" + id)
		for _, want := range []string{l.T("reason.sender_exception", "sender", "@sender.example"),
			l.T("category.promotion"), l.T("check.new")} {
			if !strings.Contains(view, template.HTMLEscapeString(want)) {
				t.Errorf("%s: mail view lacks %q", l.Tag, want)
			}
		}
		if !strings.Contains(view, `<div class="notice bad">`) {
			t.Errorf("%s: mail view has no sender warning", l.Tag)
		}
	}
	// The setup page, before there are users.
	app2 := newTestApp(t)
	app2.store.Set("setup_token", "tok")
	srv2 := httptest.NewServer(app2.routes())
	defer srv2.Close()
	for _, l := range languages {
		w := newWebClient(t, srv2, l.Tag)
		checkPage(t, idRe, l, "/setup", w.get("/setup"))
		checkPage(t, idRe, l, "/setup?token=tok", w.get("/setup?token=tok"))
	}
}

func checkPage(t *testing.T, idRe *regexp.Regexp, l *Locale, path, body string) {
	t.Helper()
	if !strings.HasSuffix(strings.TrimSpace(body), "</html>") {
		t.Errorf("%s %s: page cut short (template error?)", l.Tag, path)
	}
	if got := htmlLang(t, body); got != l.Tag {
		t.Errorf("%s %s: lang %s", l.Tag, path, got)
	}
	if m := placeholderRe.FindString(body); m != "" {
		t.Errorf("%s %s: unfilled placeholder %s", l.Tag, path, m)
	}
	if m := idRe.FindString(body); m != "" {
		t.Errorf("%s %s: message ID %s shown", l.Tag, path, m)
	}
	if l.Tag == defaultLang {
		// Language names in the language menus are written in their own language.
		rest := regexp.MustCompile(`lang="[^"]+"[^>]*>[^<]*<`).ReplaceAllString(body, "")
		// Auto-replies are mail to other people, and their default subject prefix is
		// still Chinese whatever the UI language; the auto-reply page says so.
		rest = strings.ReplaceAll(rest, "自动回复", "")
		if m := regexp.MustCompile(`\p{Han}+`).FindString(rest); m != "" {
			t.Errorf("%s %s: Chinese text %q", l.Tag, path, m)
		}
	}
}
