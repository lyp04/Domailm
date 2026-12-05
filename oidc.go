package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// oidcCache keeps the discovered provider so discovery runs once per issuer.
type oidcCache struct {
	mu       sync.Mutex
	issuer   string
	provider *oidc.Provider
}

func (a *App) oidcConfigured() bool {
	return a.store.Get("oidc_issuer") != "" && a.store.Get("oidc_client_id") != ""
}

// publicURL is the externally visible base URL of the web UI.
func (a *App) publicURL(r *http.Request) string {
	if u := strings.TrimRight(a.store.Get("public_url"), "/"); u != "" {
		return u
	}
	scheme := "http"
	if a.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (a *App) oidcSetup(ctx context.Context, r *http.Request) (*oidc.Provider, *oauth2.Config, error) {
	if !a.oidcConfigured() {
		return nil, nil, errors.New("还没有配置 SSO")
	}
	issuer := strings.TrimRight(a.store.Get("oidc_issuer"), "/")
	a.oidc.mu.Lock()
	defer a.oidc.mu.Unlock()
	if a.oidc.provider == nil || a.oidc.issuer != issuer {
		p, err := oidc.NewProvider(ctx, issuer)
		if err != nil {
			return nil, nil, err
		}
		a.oidc.provider, a.oidc.issuer = p, issuer
	}
	scopes := strings.Fields(a.store.GetDefault("oidc_scopes", "openid profile email"))
	cfg := &oauth2.Config{
		ClientID:     a.store.Get("oidc_client_id"),
		ClientSecret: a.store.Get("oidc_client_secret"),
		Endpoint:     a.oidc.provider.Endpoint(),
		RedirectURL:  a.publicURL(r) + "/auth/oidc/callback",
		Scopes:       scopes,
	}
	return a.oidc.provider, cfg, nil
}

const oidcCookie = "domailm_oidc"

func (a *App) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	_, cfg, err := a.oidcSetup(ctx, r)
	if err != nil {
		a.setFlash(w, "err", "SSO 暂时不可用："+err.Error())
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	mode := "login"
	if r.FormValue("link") == "1" && a.currentUser(r) != nil {
		mode = "link"
	}
	state, nonce, verifier := randomToken(16), randomToken(16), oauth2.GenerateVerifier()
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: url.QueryEscape(strings.Join([]string{state, nonce, verifier, mode}, "|")),
		Path: "/auth/oidc", MaxAge: 600, HttpOnly: true, Secure: a.isHTTPS(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (a *App) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		a.setFlash(w, "err", msg)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
	ck, err := r.Cookie(oidcCookie)
	if err != nil {
		fail("SSO 登录已过期，请重试")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/auth/oidc", MaxAge: -1})
	raw, _ := url.QueryUnescape(ck.Value)
	parts := strings.Split(raw, "|")
	if len(parts) != 4 || r.FormValue("state") == "" || r.FormValue("state") != parts[0] {
		fail("SSO 登录校验失败，请重试")
		return
	}
	state, nonce, verifier, mode := parts[0], parts[1], parts[2], parts[3]
	_ = state
	if e := r.FormValue("error"); e != "" {
		fail("SSO 返回错误：" + e + " " + r.FormValue("error_description"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	provider, cfg, err := a.oidcSetup(ctx, r)
	if err != nil {
		fail("SSO 暂时不可用：" + err.Error())
		return
	}
	tok, err := cfg.Exchange(ctx, r.FormValue("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		fail("SSO 换取令牌失败：" + err.Error())
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		fail("SSO 没有返回 id_token，请确认应用启用了 openid 范围")
		return
	}
	idTok, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, rawID)
	if err != nil {
		fail("SSO 令牌校验失败：" + err.Error())
		return
	}
	if idTok.Nonce != nonce {
		fail("SSO 登录校验失败，请重试")
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
		Username      string `json:"preferred_username"`
		Name          string `json:"name"`
	}
	idTok.Claims(&claims)
	subKey := idTok.Issuer + "|" + idTok.Subject

	if mode == "link" {
		c := a.currentUser(r)
		if c == nil {
			fail("请先登录再绑定 SSO")
			return
		}
		if other, _ := a.store.UserByOIDCSub(subKey); other != nil && other.ID != c.User.ID {
			a.setFlash(w, "err", "这个 SSO 账号已经绑定到用户 "+other.Username)
		} else {
			c.User.OIDCSub = subKey
			a.store.UpdateUser(c.User)
			a.setFlash(w, "ok", "已绑定 SSO 账号")
		}
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}

	u, err := a.store.UserByOIDCSub(subKey)
	if err != nil {
		fail("登录失败：" + err.Error())
		return
	}
	if u == nil {
		// First login: match the account the admin pre-authorised. An e-mail claim only
		// counts when the provider does not flag it as unverified.
		email := claims.Email
		if claims.EmailVerified != nil && !*claims.EmailVerified {
			email = ""
		}
		u, _ = a.store.UserByOIDCMatch(email, claims.Username, claims.Name)
		if u != nil {
			u.OIDCSub = subKey
			a.store.UpdateUser(u)
		}
	}
	if u == nil {
		fail("这个 SSO 账号没有被授权使用邮局，请联系管理员")
		return
	}
	a.startSession(w, r, u, "oidc")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) handleOIDCUnlink(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	if c.User.PasswordHash == "" || !a.localLoginEnabled() {
		a.setFlash(w, "err", "解绑后将无法登录：请先设置密码并确认密码登录未被关闭")
	} else {
		c.User.OIDCSub = ""
		a.store.UpdateUser(c.User)
		a.setFlash(w, "ok", "已解绑 SSO 账号")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
