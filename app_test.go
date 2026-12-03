package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Close() })
	app := &App{cfg: Config{DataDir: store.dir, DNSServers: "system"}, store: store, limiter: newAuthLimiter(), wake: make(chan struct{}, 1)}
	if app.tls, err = newTLSManager(app); err != nil {
		t.Fatal(err)
	}
	app.imap = newIMAPBackend(app)
	return app
}

func mustUser(t *testing.T, app *App, u *User) *User {
	t.Helper()
	if err := app.store.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestResolve(t *testing.T) {
	app := newTestApp(t)
	owner := mustUser(t, app, &User{Username: "owner", IsAdmin: true})
	bob := mustUser(t, app, &User{Username: "bob"})
	app.store.CreateDomain(&Domain{Name: "example.com", OwnerID: owner.ID, IncludeSubdomains: true, DKIMSelector: "s", DKIMKeyPEM: "x"})
	app.store.CreateDomain(&Domain{Name: "strict.org", OwnerID: owner.ID, IncludeSubdomains: false, DKIMSelector: "s", DKIMKeyPEM: "x"})
	app.store.CreateRoute("alice@example.com", bob.ID, false)
	app.store.CreateRoute("@team.example.com", bob.ID, true)
	app.store.CreateRoute("@only.strict.org", bob.ID, false)

	cases := []struct {
		addr  string
		users []int64 // nil = not accepted
	}{
		{"anything@example.com", []int64{owner.ID}},
		{"Anything@Sub.Example.COM", []int64{owner.ID}},
		{"alice@example.com", []int64{bob.ID}},
		{"ALICE@example.com", []int64{bob.ID}},
		{"alice@sub.example.com", []int64{owner.ID}},
		{"x@team.example.com", []int64{bob.ID, owner.ID}},
		{"x@a.b.team.example.com", []int64{bob.ID, owner.ID}},
		{"x@strict.org", []int64{owner.ID}},
		{"x@sub.strict.org", nil},
		{"x@only.strict.org", []int64{bob.ID}},
		{"x@notexample.com", nil},
		{"x@com", nil},
		{"broken", nil},
	}
	for _, c := range cases {
		res, err := app.store.Resolve(c.addr)
		if err != nil {
			t.Fatalf("%s: %v", c.addr, err)
		}
		var got []int64
		if res != nil {
			got = res.Users
		}
		if len(got) != len(c.users) {
			t.Errorf("%s: got %v, want %v", c.addr, got, c.users)
			continue
		}
		for i := range got {
			if got[i] != c.users[i] {
				t.Errorf("%s: got %v, want %v", c.addr, got, c.users)
			}
		}
	}

	if !app.store.CanSendAs(owner, "whatever@x.example.com") || !app.store.CanSendAs(owner, "alice@example.com") {
		t.Error("owner should be able to send as any address under the domain")
	}
	if !app.store.CanSendAs(bob, "dev@team.example.com") || app.store.CanSendAs(bob, "ceo@example.com") || app.store.CanSendAs(bob, "x@gmail.com") {
		t.Error("delegate send permissions are wrong")
	}
}

// fakeIDP is a minimal OpenID Connect provider.
type fakeIDP struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	challenge string // code_challenge seen at /authorize
	nonce     string
	claims    map[string]any // extra claims for the next id_token
}

func newFakeIDP(t *testing.T) *fakeIDP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp := &fakeIDP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.srv.URL, "authorization_endpoint": idp.srv.URL + "/authorize", "token_endpoint": idp.srv.URL + "/token",
			"jwks_uri": idp.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		claims := map[string]any{"iss": idp.srv.URL, "aud": "client-1", "sub": "user-42", "nonce": idp.nonce,
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
		for k, v := range idp.claims {
			claims[k] = v
		}
		tok, _ := jwt.Signed(signer).Claims(claims).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": tok})
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func TestOIDCLogin(t *testing.T) {
	app := newTestApp(t)
	idp := newFakeIDP(t)
	boss := mustUser(t, app, &User{Username: "boss", IsAdmin: true, OIDCMatch: "boss@corp.example"})
	app.store.Set("oidc_issuer", idp.srv.URL)
	app.store.Set("oidc_client_id", "client-1")
	app.store.Set("oidc_client_secret", "secret")
	web := httptest.NewServer(app.routes())
	defer web.Close()

	// login runs the whole redirect dance and returns where the callback sends the browser.
	login := func(claims map[string]any, tamperState bool) (string, *http.Client) {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(web.URL + "/auth/oidc/start")
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 302 || !strings.HasPrefix(loc.String(), idp.srv.URL+"/authorize") {
			t.Fatalf("start: status %d location %s", resp.StatusCode, loc)
		}
		q := loc.Query()
		if q.Get("redirect_uri") != web.URL+"/auth/oidc/callback" || q.Get("code_challenge_method") != "S256" {
			t.Fatalf("bad authorize request: %v", q)
		}
		idp.challenge, idp.nonce, idp.claims = q.Get("code_challenge"), q.Get("nonce"), claims
		state := q.Get("state")
		if tamperState {
			state = "forged"
		}
		resp, err = c.Get(web.URL + "/auth/oidc/callback?code=abc&state=" + state)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Header.Get("Location"), c
	}

	// An SSO account nobody authorised is turned away.
	if loc, c := login(map[string]any{"email": "stranger@corp.example", "email_verified": true}, false); loc != "/login" {
		t.Errorf("stranger: redirected to %q, want /login", loc)
	} else if resp, _ := c.Get(web.URL + "/settings"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("stranger got a session")
	}
	// A matching but unverified e-mail does not count.
	if loc, _ := login(map[string]any{"email": "boss@corp.example", "email_verified": false}, false); loc != "/login" {
		t.Errorf("unverified email: redirected to %q, want /login", loc)
	}
	// A forged state is rejected.
	if loc, _ := login(map[string]any{"email": "boss@corp.example", "email_verified": true}, true); loc != "/login" {
		t.Errorf("forged state: redirected to %q, want /login", loc)
	}
	// The pre-authorised account logs in and gets bound to the subject.
	loc, c := login(map[string]any{"email": "boss@corp.example", "email_verified": true}, false)
	if loc != "/" {
		t.Fatalf("authorised login: redirected to %q, want /", loc)
	}
	if resp, _ := c.Get(web.URL + "/settings"); resp.StatusCode != 200 {
		t.Errorf("settings after login: %d", resp.StatusCode)
	}
	u, _ := app.store.UserByID(boss.ID)
	if u.OIDCSub != idp.srv.URL+"|user-42" {
		t.Errorf("subject not bound: %q", u.OIDCSub)
	}
	// Once bound, the subject alone identifies the user, whatever the e-mail says now.
	if loc, _ := login(map[string]any{"email": "renamed@corp.example"}, false); loc != "/" {
		t.Errorf("bound subject login: redirected to %q", loc)
	}
	// Casdoor-style accounts can also be matched by username.
	mustUser(t, app, &User{Username: "carol", OIDCMatch: "carol"})
	idpSub := map[string]any{"sub": "user-77", "preferred_username": "carol"}
	if loc, _ := login(idpSub, false); loc != "/" {
		t.Errorf("username match: redirected to %q", loc)
	}
}

func TestClassifyAnthropic(t *testing.T) {
	app := newTestApp(t)
	var got map[string]any
	var beta, key string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		beta, key = r.Header.Get("anthropic-beta"), r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &got)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","stop_reason":"end_turn",
			"content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"text","text":"{\"category\":\"phishing\",\"reason\":\"仿冒银行\"}"}],
			"usage":{"input_tokens":10,"output_tokens":10}}`)
	}))
	defer api.Close()
	app.store.Set("ai_provider", "anthropic")
	app.store.Set("ai_api_key", "sk-ant-test")
	app.store.Set("ai_base_url", api.URL)

	raw := "From: Bank <a@b.example>\r\nSubject: verify\r\nContent-Type: text/html\r\n\r\n<p>Click <b>here</b> to verify</p><script>x()</script>"
	c, err := app.Classify(context.Background(), ClassifyInput{From: "Bank <a@b.example>", Subject: "verify", Auth: "spf=fail", Raw: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	if c.Category != "phishing" || c.Reason != "仿冒银行" {
		t.Errorf("got %+v", c)
	}
	if key != "Bearer sk-ant-test" || !strings.Contains(beta, "server-side-fallback-2026-07-01") {
		t.Errorf("headers: key=%q beta=%q", key, beta)
	}
	if got["model"] != DefaultAIModel || got["fallbacks"] != "default" {
		t.Errorf("model/fallbacks: %v / %v", got["model"], got["fallbacks"])
	}
	oc, _ := got["output_config"].(map[string]any)
	format, _ := oc["format"].(map[string]any)
	if oc["effort"] != "low" || format["type"] != "json_schema" {
		t.Errorf("output_config: %v", oc)
	}
	if _, has := got["thinking"]; has {
		t.Error("thinking must not be configured explicitly")
	}
	user := got["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(user, "Click here to verify") || strings.Contains(user, "x()") {
		t.Errorf("HTML body not reduced to text: %q", user)
	}

	// A reply outside the schema is an error, so the mail falls back to the inbox.
	if _, err := parseClassification(`{"category":"delete-everything","reason":"x"}`); err == nil {
		t.Error("unknown category accepted")
	}
}

func TestAIExceptions(t *testing.T) {
	rules := []*AIException{
		{ID: 1, Kind: "sender", Value: "news@brand.example", Mailbox: "INBOX"},
		{ID: 2, Kind: "sender", Value: "@shop.example", Mailbox: "Archive"},
		{ID: 3, Kind: "topic", Value: "相机和镜头的促销", Mailbox: "INBOX"},
	}
	for _, tc := range []struct {
		from   string
		authed bool
		want   int64
	}{
		{"news@brand.example", true, 1},
		{"News@Brand.Example", true, 1},
		{"other@brand.example", true, 0},
		{"deals@shop.example", true, 2},
		{"deals@mail.shop.example", true, 2},
		{"deals@notshop.example", true, 0},
		{"news@brand.example", false, 0}, // spoofable: no aligned SPF/DKIM
		{"", true, 0},
	} {
		var got int64
		if ex := senderException(rules, tc.from, tc.authed); ex != nil {
			got = ex.ID
		}
		if got != tc.want {
			t.Errorf("senderException(%q, authed=%v) = %d, want %d", tc.from, tc.authed, got, tc.want)
		}
	}

	app := newTestApp(t)
	for _, r := range rules {
		if err := app.store.CreateAIException(r); err != nil {
			t.Fatal(err)
		}
	}
	reply, system := "", ""
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Role, Content string }
		}
		json.NewDecoder(r.Body).Decode(&req)
		system = req.Messages[0].Content
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": reply}}}})
	}))
	defer api.Close()
	app.store.Set("ai_provider", "openai")
	app.store.Set("ai_api_key", "k")
	app.store.Set("ai_base_url", api.URL)
	app.store.Set("ai_model", "m")
	in := ClassifyInput{From: "Shop <a@b.example>", Subject: "sale", Raw: []byte("Subject: sale\r\n\r\ncamera sale")}

	reply = `{"category":"promotion","reason":"促销","exception":1}`
	c, err := app.Classify(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if c.Category != "promotion" || c.Rule == nil || c.Rule.Value != "相机和镜头的促销" {
		t.Errorf("topic exception not applied: %+v", c)
	}
	if !strings.Contains(system, "1. 相机和镜头的促销") || strings.Contains(system, "brand.example") {
		t.Errorf("prompt should list topic exceptions only: %q", system)
	}

	// Phishing never benefits from an exception, and unknown numbers are ignored.
	for _, reply = range []string{
		`{"category":"phishing","reason":"仿冒","exception":1}`,
		`{"category":"promotion","reason":"促销","exception":7}`,
		`{"category":"promotion","reason":"促销","exception":0}`,
		`{"category":"promotion","reason":"促销"}`,
	} {
		c, err := app.Classify(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if c.Rule != nil {
			t.Errorf("reply %s must not match an exception", reply)
		}
	}
}

func TestAddressBook(t *testing.T) {
	app := newTestApp(t)
	u := mustUser(t, app, &User{Username: "me", DefaultAddress: "me@example.com"})
	s := app.store
	now := time.Now()
	rec := func(addr, domain string, verified bool) {
		t.Helper()
		if err := s.RecordAddressSender(u.ID, addr, domain, verified, now); err != nil {
			t.Fatal(err)
		}
	}

	for from, want := range map[string]string{"a@mail.chase.com": "chase.com", "x@news.foo.co.uk": "foo.co.uk", "": "unknown"} {
		if got := senderDomain(from, ""); got != want {
			t.Errorf("senderDomain(%q) = %q, want %q", from, got, want)
		}
	}

	rec("Chase@example.com", "chase.com", true) // first sender: the party the address was given to
	rec("chase@example.com", "chase.com", true)
	rec("chase@example.com", "spam.biz", false)
	rec("kp@example.com", "kaiserpermanente.org", true)
	rec("me@example.com", "anyone.example", true)
	rec("me@example.com", "other.example", true)

	info := func(addr string) *AddressInfo {
		t.Helper()
		i, err := s.AddressInfo(u, addr)
		if err != nil || i == nil {
			t.Fatalf("AddressInfo(%s): %v %v", addr, i, err)
		}
		return i
	}
	chase := info("chase@example.com")
	if chase.Status() != "alert" || chase.Count != 3 || len(chase.Expected()) != 1 || chase.Expected()[0].Domain != "chase.com" ||
		chase.Expected()[0].Count != 2 || len(chase.Unexpected()) != 1 || chase.Unexpected()[0].Unverified != 1 {
		t.Errorf("chase@: status=%s %+v", chase.Status(), chase)
	}
	if st := info("kp@example.com").Status(); st != "ok" {
		t.Errorf("kp@ status = %s", st)
	}
	if st := info("me@example.com").Status(); st != "open" {
		t.Errorf("default address should be public, got %s", st)
	}
	book, _ := s.AddressBook(u)
	if len(book) != 3 || alertCount(book) != 1 {
		t.Errorf("book: %d addresses, %d alerts", len(book), alertCount(book))
	}

	msg := func(from, auth string) *Message {
		return &Message{RcptTo: "chase@example.com", FromAddr: from, Auth: auth}
	}
	for _, tc := range []struct {
		m    *Message
		want string
	}{
		{msg("alerts@mail.chase.com", "spf=pass dkim=pass dmarc=pass align=pass"), ""},
		{msg("alerts@chase.com", "spf=none dkim=none dmarc=none align=fail"), "unverified"},
		{msg("win@spam.biz", "spf=pass dkim=none dmarc=none align=pass"), "new"},
		{msg("never@seen.example", "spf=pass dkim=none dmarc=none align=pass"), "new"},
		{msg("me@example.com", "local"), ""},
		{&Message{FromAddr: "win@spam.biz"}, ""}, // a sent copy, not a delivery
	} {
		if got := checkSender(chase, tc.m).Status; got != tc.want {
			t.Errorf("checkSender(from=%s auth=%q) = %q, want %q", tc.m.FromAddr, tc.m.Auth, got, tc.want)
		}
	}

	// Reviewing: confirm the leak, then the address no longer asks for attention.
	if err := s.SetSenderState(u.ID, "chase@example.com", "spam.biz", senderLeak); err != nil {
		t.Fatal(err)
	}
	chase = info("chase@example.com")
	if chase.Status() != "leak" || checkSender(chase, msg("win@spam.biz", "align=pass")).Status != "leak" {
		t.Errorf("after confirming leak: %s", chase.Status())
	}
	s.SetSenderState(u.ID, "chase@example.com", "spam.biz", senderExpected)
	if st := info("chase@example.com").Status(); st != "ok" {
		t.Errorf("after accepting sender: %s", st)
	}
	// A public address can be switched to checked.
	s.SetAddressOpen(u.ID, "me@example.com", false)
	if st := info("me@example.com").Status(); st != "alert" {
		t.Errorf("me@ with checking on: %s", st)
	}

	// Another user's record is separate.
	other := mustUser(t, app, &User{Username: "other"})
	if book, _ := s.AddressBook(other); len(book) != 0 {
		t.Errorf("other user sees %d addresses", len(book))
	}

	// Mail delivered before the feature existed is picked up once.
	mb, err := s.EnsureMailbox(other.ID, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	for i, from := range []string{"hello@shop.example", "x@spam.biz"} {
		s.AddMessage(mb, &Message{BlobID: "b", RcptTo: "shop@example.com", FromAddr: from, Auth: "spf=pass dkim=pass dmarc=pass", Date: now.Add(time.Duration(i) * time.Minute)})
	}
	s.AddMessage(mb, &Message{BlobID: "b", RcptTo: "shop@example.com", FromAddr: "me@example.com", Auth: "local"})
	s.Set("address_backfill", "")
	if err := s.backfillAddressSenders(); err != nil {
		t.Fatal(err)
	}
	shop, _ := s.AddressInfo(other, "shop@example.com")
	if shop == nil || shop.Count != 2 || len(shop.Expected()) != 1 || shop.Expected()[0].Domain != "shop.example" || len(shop.Unexpected()) != 1 {
		t.Errorf("backfill: %+v", shop)
	}
}
