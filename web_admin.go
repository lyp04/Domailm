package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func redirectBack(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (a *App) result(w http.ResponseWriter, r *http.Request, c *reqCtx, to string, err error, okMsg string) {
	if err != nil {
		msg := c.L.Err(err)
		if strings.Contains(msg, "UNIQUE constraint") {
			msg = c.T("err.duplicate")
		}
		a.setFlash(w, "err", msg)
	} else if okMsg != "" {
		a.setFlash(w, "ok", okMsg)
	}
	redirectBack(w, r, to)
}

// ---------- personal settings ----------

func (a *App) renderSettings(w http.ResponseWriter, r *http.Request, c *reqCtx, newPassword string) {
	pws, _ := a.store.AppPasswords(c.User.ID)
	a.render(w, r, c, "settings", &pageData{Title: c.T("settings.title"), Nav: "settings", D: map[string]any{
		"AppPasswords": pws, "Hostname": a.Hostname(), "OIDC": a.oidcConfigured(),
		"OIDCName": a.store.GetDefault("oidc_name", "SSO"), "Linked": c.User.OIDCSub != "",
		"HasPassword": c.User.PasswordHash != "", "Local": a.localLoginEnabled(),
		"NewPassword": newPassword, // shown exactly once, right after creation
		"Languages":   languages,
	}})
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.renderSettings(w, r, c, "")
}

func (a *App) handleSettingsAccount(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	_, addr := parseOneAddr(r.FormValue("default_address"))
	if addr == "" || !a.store.CanSendAs(c.User, addr) {
		a.setFlash(w, "err", c.T("settings.err_default_address"))
		redirectBack(w, r, "/settings")
		return
	}
	c.User.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
	c.User.DefaultAddress = addr
	c.User.RewriteReplyFrom = r.FormValue("rewrite_reply_from") == "1"
	a.result(w, r, c, "/settings", a.store.UpdateUser(c.User), c.T("flash.saved"))
}

func (a *App) handleSettingsPassword(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	if c.User.PasswordHash != "" && bcrypt.CompareHashAndPassword([]byte(c.User.PasswordHash), []byte(r.FormValue("current"))) != nil {
		a.setFlash(w, "err", c.T("settings.err_current_password"))
		redirectBack(w, r, "/settings")
		return
	}
	if len(r.FormValue("new")) < 10 {
		a.setFlash(w, "err", c.T("settings.err_new_password_short"))
		redirectBack(w, r, "/settings")
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(r.FormValue("new")), bcrypt.DefaultCost)
	c.User.PasswordHash = string(hash)
	a.result(w, r, c, "/settings", a.store.UpdateUser(c.User), c.T("settings.password_changed"))
}

func (a *App) handleAppPasswordCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = c.T("settings.app_pw.unnamed")
	}
	pw, err := a.store.CreateAppPassword(c.User.ID, name)
	if err != nil {
		a.result(w, r, c, "/settings", err, "")
		return
	}
	a.renderSettings(w, r, c, pw)
}

func (a *App) handleAppPasswordDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/settings#app-passwords", a.store.DeleteAppPassword(c.User.ID, formID(r, "id")), c.T("settings.app_pw.revoked"))
}

// ---------- domains & DNS ----------

func (a *App) handleDomains(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ds, _ := a.store.Domains()
	us, _ := a.store.Users()
	a.render(w, r, c, "domains", &pageData{Title: c.T("nav.domains"), Nav: "domains", D: map[string]any{"Domains": ds, "Users": us}})
}

func (a *App) handleDomainCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	if !validDomain(name) {
		a.setFlash(w, "err", c.T("err.domain_invalid"))
		redirectBack(w, r, "/admin/domains")
		return
	}
	d, err := a.createDomain(name, c.User.ID, r.FormValue("include_subdomains") == "1")
	if err != nil {
		a.result(w, r, c, "/admin/domains", err, "")
		return
	}
	redirectBack(w, r, fmt.Sprintf("/admin/domains/%d", d.ID))
}

func (a *App) handleDomainDNS(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	d, err := a.store.DomainByID(formID(r, "id"))
	if err != nil || d == nil {
		http.NotFound(w, r)
		return
	}
	recs := a.CheckDNS(r.Context(), d, c.L)
	probes := a.CheckConnectivity(r.Context(), c.L)
	ready, todo := 0, 0
	for _, rec := range recs {
		if rec.Optional {
			continue
		}
		if rec.Ready() {
			ready++
		} else {
			todo++
		}
	}
	us, _ := a.store.Users()
	a.render(w, r, c, "dns", &pageData{Title: c.T("dns.title", "domain", d.Name), Nav: "domains", D: map[string]any{
		"Domain": d, "Records": recs, "Probes": probes, "Ready": ready, "Todo": todo, "Required": ready + todo, "Users": us,
		"Hostname": a.Hostname(), "Checked": time.Now(),
	}})
}

func (a *App) handleDomainUpdate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	d, err := a.store.DomainByID(formID(r, "id"))
	if err != nil || d == nil {
		http.NotFound(w, r)
		return
	}
	d.IncludeSubdomains = r.FormValue("include_subdomains") == "1"
	if owner := formID(r, "owner_id"); owner != 0 {
		d.OwnerID = owner
	}
	a.result(w, r, c, fmt.Sprintf("/admin/domains/%d", d.ID), a.store.UpdateDomain(d), c.T("flash.saved"))
}

func (a *App) handleDomainDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/admin/domains", a.store.DeleteDomain(formID(r, "id")), c.T("dns.removed"))
}

// ---------- users ----------

func (a *App) handleUsers(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	us, _ := a.store.Users()
	a.render(w, r, c, "users", &pageData{Title: c.T("nav.users"), Nav: "users", D: map[string]any{"Users": us, "OIDC": a.oidcConfigured()}})
}

func (a *App) handleUserCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	u := &User{
		Username:       strings.TrimSpace(r.FormValue("username")),
		DisplayName:    strings.TrimSpace(r.FormValue("display_name")),
		DefaultAddress: strings.ToLower(strings.TrimSpace(r.FormValue("default_address"))),
		OIDCMatch:      strings.TrimSpace(r.FormValue("oidc_match")),
		IsAdmin:        r.FormValue("is_admin") == "1",
	}
	pw := r.FormValue("password")
	switch {
	case u.Username == "" || strings.ContainsAny(u.Username, " @"):
		a.setFlash(w, "err", c.T("err.username_invalid"))
	case pw == "" && u.OIDCMatch == "":
		a.setFlash(w, "err", c.T("users.err_no_login"))
	case pw != "" && len(pw) < 10:
		a.setFlash(w, "err", c.T("err.password_short"))
	default:
		if pw != "" {
			hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
			u.PasswordHash = string(hash)
		}
		a.result(w, r, c, "/admin/users", a.store.CreateUser(u), c.T("users.created"))
		return
	}
	redirectBack(w, r, "/admin/users")
}

func (a *App) handleUserUpdate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	u, err := a.store.UserByID(formID(r, "id"))
	if err != nil || u == nil {
		http.NotFound(w, r)
		return
	}
	u.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
	u.DefaultAddress = strings.ToLower(strings.TrimSpace(r.FormValue("default_address")))
	if m := strings.TrimSpace(r.FormValue("oidc_match")); m != u.OIDCMatch {
		u.OIDCMatch, u.OIDCSub = m, "" // re-bind on the next SSO login
	}
	if u.ID != c.User.ID {
		u.IsAdmin = r.FormValue("is_admin") == "1"
	}
	if pw := r.FormValue("password"); pw != "" {
		if len(pw) < 10 {
			a.setFlash(w, "err", c.T("err.password_short"))
			redirectBack(w, r, "/admin/users")
			return
		}
		hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		u.PasswordHash = string(hash)
	}
	a.result(w, r, c, "/admin/users", a.store.UpdateUser(u), c.T("flash.saved"))
}

func (a *App) handleUserDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	id := formID(r, "id")
	if id == c.User.ID {
		a.setFlash(w, "err", c.T("users.err_delete_self"))
		redirectBack(w, r, "/admin/users")
		return
	}
	a.result(w, r, c, "/admin/users", a.store.DeleteUser(id), c.T("users.deleted"))
}

// ---------- routes ----------

func (a *App) checkPattern(p string) (string, error) {
	p, err := normalizePattern(p)
	if err != nil {
		return "", err
	}
	host := p[strings.LastIndex(p, "@")+1:]
	if d, _ := a.store.FindDomain(host); d == nil {
		return "", errMsg("routes.err_unknown_domain", "domain", host)
	}
	return p, nil
}

func (a *App) handleRoutes(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	rs, _ := a.store.Routes()
	us, _ := a.store.Users()
	ds, _ := a.store.Domains()
	a.render(w, r, c, "routes", &pageData{Title: c.T("nav.routes"), Nav: "routes", D: map[string]any{"Routes": rs, "Users": us, "Domains": ds}})
}

func (a *App) handleRouteCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	p, err := a.checkPattern(r.FormValue("pattern"))
	if err == nil {
		err = a.store.CreateRoute(p, formID(r, "user_id"), r.FormValue("keep_owner_copy") == "1")
	}
	a.result(w, r, c, "/admin/routes", err, c.T("routes.added"))
}

func (a *App) handleRouteDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/admin/routes", a.store.DeleteRoute(formID(r, "id")), c.T("routes.deleted"))
}

// ---------- auto-replies ----------

func (a *App) handleAutoReplies(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	list, _ := a.store.AutoReplies()
	a.render(w, r, c, "autoreply", &pageData{Title: c.T("nav.autoreply"), Nav: "autoreply", D: map[string]any{"List": list}})
}

func (a *App) handleAutoReplySave(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	p, err := a.checkPattern(r.FormValue("pattern"))
	if err == nil && strings.TrimSpace(r.FormValue("body")) == "" {
		err = errMsg("autoreply.err_body_empty")
	}
	if err == nil {
		hours, _ := strconv.Atoi(r.FormValue("interval_hours"))
		if hours < 1 {
			hours = 24
		}
		err = a.store.SaveAutoReply(&AutoReply{ID: formID(r, "id"), Pattern: p, Enabled: r.FormValue("enabled") == "1",
			Subject: strings.TrimSpace(r.FormValue("subject")), Body: r.FormValue("body"), IntervalHours: hours})
	}
	a.result(w, r, c, "/admin/autoreply", err, c.T("flash.saved"))
}

func (a *App) handleAutoReplyDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/admin/autoreply", a.store.DeleteAutoReply(formID(r, "id")), c.T("flash.deleted"))
}

// ---------- AI ----------

type categoryView struct {
	ID, Box string
}

func (a *App) aiData() map[string]any {
	var cats []categoryView
	for _, cat := range categories {
		cats = append(cats, categoryView{cat.ID, a.mailboxFor(cat.ID)})
	}
	rules, _ := a.store.AIExceptions()
	return map[string]any{
		"Exceptions": rules,
		"Enabled":    a.store.Get("ai_enabled") == "1", "Provider": a.store.GetDefault("ai_provider", "anthropic"),
		"BaseURL": a.store.Get("ai_base_url"), "Model": a.store.Get("ai_model"), "HasKey": a.store.Get("ai_api_key") != "",
		"Extra": a.store.Get("ai_extra_prompt"), "Categories": cats, "DefaultModel": DefaultAIModel,
		"Boxes": []string{"INBOX", "Promotions", "Junk", "Archive", "Trash"},
	}
}

func (a *App) handleAI(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.render(w, r, c, "ai", &pageData{Title: c.T("nav.ai"), Nav: "ai", D: a.aiData()})
}

func (a *App) handleAISave(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.store.Set("ai_enabled", r.FormValue("enabled"))
	a.store.Set("ai_provider", r.FormValue("provider"))
	a.store.Set("ai_base_url", strings.TrimSpace(r.FormValue("base_url")))
	a.store.Set("ai_model", strings.TrimSpace(r.FormValue("model")))
	a.store.Set("ai_extra_prompt", strings.TrimSpace(r.FormValue("extra")))
	if k := strings.TrimSpace(r.FormValue("api_key")); k != "" {
		a.store.Set("ai_api_key", k)
	}
	for _, cat := range categories {
		if box := strings.TrimSpace(r.FormValue("action_" + cat.ID)); box != "" {
			a.store.Set("ai_action_"+cat.ID, box)
		}
	}
	a.result(w, r, c, "/admin/ai", nil, c.T("flash.saved"))
}

func (a *App) handleAITest(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	d := a.aiData()
	d["TestFrom"], d["TestSubject"], d["TestBody"] = r.FormValue("from"), r.FormValue("subject"), r.FormValue("body")
	pd := &pageData{Title: c.T("nav.ai"), Nav: "ai", D: d}
	start := time.Now()
	rules, _ := a.store.AIExceptions()
	_, fromAddr := parseOneAddr(r.FormValue("from"))
	if ex := senderException(rules, fromAddr, true); ex != nil {
		d["TestSender"], d["TestBox"] = ex, ex.Mailbox
		a.render(w, r, c, "ai", pd)
		return
	}
	res, err := a.Classify(ctx, ClassifyInput{From: r.FormValue("from"), To: c.User.DefaultAddress, Subject: r.FormValue("subject"), Auth: "（测试，未验证）", Text: r.FormValue("body")})
	if err != nil {
		pd.Error = c.T("ai.test_failed", "err", err)
	} else {
		d["TestResult"] = res
		d["TestBox"] = a.mailboxFor(res.Category)
		if res.Rule != nil {
			d["TestBox"] = res.Rule.Mailbox
		}
		d["TestTook"] = time.Since(start).Round(100 * time.Millisecond).String()
	}
	a.render(w, r, c, "ai", pd)
}

func (a *App) handleAIExceptionCreate(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	e := &AIException{Kind: r.FormValue("kind"), Value: strings.TrimSpace(r.FormValue("value")), Mailbox: strings.TrimSpace(r.FormValue("mailbox"))}
	if e.Mailbox == "" {
		e.Mailbox = "INBOX"
	}
	var err error
	switch {
	case e.Value == "":
		err = errMsg("ai.err_exception_empty")
	case e.Kind == "sender":
		e.Value = strings.ToLower(e.Value)
		if !strings.Contains(e.Value, "@") {
			e.Value = "@" + e.Value
		}
		if host := e.Value[strings.LastIndex(e.Value, "@")+1:]; !validDomain(host) || strings.Count(e.Value, "@") != 1 {
			err = errMsg("ai.err_exception_sender")
		}
	case e.Kind == "topic":
		if len([]rune(e.Value)) > 300 {
			err = errMsg("ai.err_exception_long")
		}
	default:
		err = errMsg("ai.err_exception_kind")
	}
	if err == nil {
		err = a.store.CreateAIException(e)
	}
	a.result(w, r, c, "/admin/ai#exceptions", err, c.T("ai.exception_added"))
}

func (a *App) handleAIExceptionDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/admin/ai#exceptions", a.store.DeleteAIException(formID(r, "id")), c.T("ai.exception_deleted"))
}

// ---------- OIDC ----------

func (a *App) handleOIDCSettings(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.render(w, r, c, "oidc", &pageData{Title: c.T("nav.oidc"), Nav: "oidc", D: map[string]any{
		"Issuer": a.store.Get("oidc_issuer"), "ClientID": a.store.Get("oidc_client_id"), "HasSecret": a.store.Get("oidc_client_secret") != "",
		"Scopes": a.store.GetDefault("oidc_scopes", "openid profile email"), "Name": a.store.GetDefault("oidc_name", "SSO"),
		"Callback": a.publicURL(r) + "/auth/oidc/callback", "LocalDisabled": a.store.Get("local_login_disabled") == "1",
		"ViaOIDC": c.Via == "oidc", "Linked": c.User.OIDCSub != "",
	}})
}

func (a *App) handleOIDCSave(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	issuer := strings.TrimRight(strings.TrimSpace(r.FormValue("issuer")), "/")
	disable := r.FormValue("local_login_disabled") == "1"
	if disable && c.Via != "oidc" {
		// Only someone who has proven that SSO works for them may turn passwords off.
		a.setFlash(w, "err", c.T("oidc.err_disable_needs_sso"))
		redirectBack(w, r, "/admin/oidc")
		return
	}
	a.store.Set("oidc_issuer", issuer)
	a.store.Set("oidc_client_id", strings.TrimSpace(r.FormValue("client_id")))
	if s := strings.TrimSpace(r.FormValue("client_secret")); s != "" {
		a.store.Set("oidc_client_secret", s)
	}
	a.store.Set("oidc_scopes", strings.TrimSpace(r.FormValue("scopes")))
	a.store.Set("oidc_name", strings.TrimSpace(r.FormValue("name")))
	a.store.Set("local_login_disabled", r.FormValue("local_login_disabled"))

	if issuer != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if _, _, err := a.oidcSetup(ctx, r); err != nil {
			a.setFlash(w, "err", c.T("oidc.err_discovery", "err", err))
			redirectBack(w, r, "/admin/oidc")
			return
		}
	}
	a.result(w, r, c, "/admin/oidc", nil, c.T("oidc.saved"))
}

// ---------- system ----------

func (a *App) handleSystem(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.render(w, r, c, "system", &pageData{Title: c.T("nav.system"), Nav: "system", D: map[string]any{
		"Hostname": a.Hostname(), "IPv4": a.store.Get("public_ipv4"), "IPv6": a.store.Get("public_ipv6"),
		"PublicURL": a.store.Get("public_url"), "DNS": a.store.GetDefault("dns_resolver", "1.1.1.1:53,8.8.8.8:53"),
		"RelayHost": a.store.Get("relay_host"), "RelayUser": a.store.Get("relay_user"), "HasRelayPass": a.store.Get("relay_pass") != "",
		"OutboundTLS": a.outboundTLSMode(), "DANE": a.store.GetDefault("outbound_dane", "auto"),
		"HonourSTS": a.store.Get("outbound_mta_sts") != "off", "STSMode": a.ownSTSMode(), "SendLimit": a.sendLimitPerHour(),
	}})
}

func (a *App) handleSystemSave(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	host := strings.ToLower(strings.TrimSpace(r.FormValue("hostname")))
	ip4, ip6 := strings.TrimSpace(r.FormValue("ipv4")), strings.TrimSpace(r.FormValue("ipv6"))
	switch {
	case !validDomain(host):
		a.setFlash(w, "err", c.T("err.hostname_invalid"))
	case ip4 != "" && (net.ParseIP(ip4) == nil || net.ParseIP(ip4).To4() == nil):
		a.setFlash(w, "err", c.T("system.err_ipv4"))
	case ip6 != "" && (net.ParseIP(ip6) == nil || net.ParseIP(ip6).To4() != nil):
		a.setFlash(w, "err", c.T("system.err_ipv6"))
	case strings.TrimSpace(r.FormValue("send_limit")) != "" && !isUint(strings.TrimSpace(r.FormValue("send_limit"))):
		a.setFlash(w, "err", c.T("system.err_send_limit"))
	default:
		pick := func(v string, allowed ...string) string {
			for _, x := range allowed {
				if v == x {
					return v
				}
			}
			return allowed[0]
		}
		a.store.Set("outbound_tls", pick(r.FormValue("outbound_tls"), "opportunistic", "require", "verify"))
		a.store.Set("outbound_dane", pick(r.FormValue("outbound_dane"), "auto", "on", "off"))
		a.store.Set("mta_sts_mode", pick(r.FormValue("mta_sts_mode"), "off", "testing", "enforce"))
		if r.FormValue("outbound_mta_sts") == "1" {
			a.store.Set("outbound_mta_sts", "on")
		} else {
			a.store.Set("outbound_mta_sts", "off")
		}
		if v := strings.TrimSpace(r.FormValue("send_limit")); v != "" {
			a.store.Set("send_limit_per_hour", v)
		}
		a.store.Set("hostname", host)
		a.store.Set("public_ipv4", ip4)
		a.store.Set("public_ipv6", ip6)
		a.store.Set("public_url", strings.TrimRight(strings.TrimSpace(r.FormValue("public_url")), "/"))
		a.store.Set("dns_resolver", strings.TrimSpace(r.FormValue("dns")))
		a.store.Set("relay_host", strings.TrimSpace(r.FormValue("relay_host")))
		a.store.Set("relay_user", strings.TrimSpace(r.FormValue("relay_user")))
		if p := r.FormValue("relay_pass"); p != "" {
			a.store.Set("relay_pass", p)
		}
		if r.FormValue("relay_host") == "" {
			a.store.Set("relay_pass", "")
		}
		a.setFlash(w, "ok", c.T("flash.saved"))
	}
	redirectBack(w, r, "/admin/system")
}

func isUint(s string) bool {
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

func (a *App) handleQueue(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	list, _ := a.store.RecentOutbound(100)
	a.render(w, r, c, "queue", &pageData{Title: c.T("nav.queue"), Nav: "queue", D: map[string]any{"List": list}})
}
