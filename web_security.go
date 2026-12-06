package main

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- security & anti-spam ----------

func (a *App) handleSecurity(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	bans, _ := a.store.Bans()
	blocks, _ := a.store.SenderBlocks()
	set := a.spamSettings()
	var dnsblErrors []string
	dnsblErrs.Range(func(k, v any) bool {
		dnsblErrors = append(dnsblErrors, k.(string)+": "+v.(string))
		return true
	})
	sort.Strings(dnsblErrors)
	auto := 0
	for _, b := range bans {
		if !b.Manual {
			auto++
		}
	}
	dnsbl := strings.Join(set.DNSBL, ", ")
	if a.store.Get("spam_dnsbl") == "off" {
		dnsbl = "off"
	}
	a.render(w, r, c, "security", &pageData{Title: c.T("nav.security"), Nav: "security", D: map[string]any{
		"Bans": bans, "AutoBans": auto, "Blocks": blocks, "Allowlist": a.store.Get("ip_allowlist"),
		"S": set, "DNSBL": dnsbl, "DNSBLErrors": dnsblErrors,
		"JunkScore": fmtScore(set.JunkScore), "RejectScore": fmtScore(set.RejectScore),
		"DNSBLResolver": a.store.GetDefault("spam_dnsbl_resolver", "system"),
	}})
}

func fmtScore(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func (a *App) handleSecuritySave(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	bool01 := func(k string) string {
		if r.FormValue(k) == "1" {
			return "1"
		}
		return "0"
	}
	junk, err1 := strconv.ParseFloat(strings.TrimSpace(r.FormValue("junk_score")), 64)
	reject, err2 := strconv.ParseFloat(strings.TrimSpace(r.FormValue("reject_score")), 64)
	switch {
	case err1 != nil || err2 != nil || junk <= 0 || reject <= 0:
		a.setFlash(w, "err", c.T("security.err_score_positive"))
		redirectBack(w, r, "/admin/security")
		return
	case reject <= junk:
		a.setFlash(w, "err", c.T("security.err_reject_above_junk"))
		redirectBack(w, r, "/admin/security")
		return
	}
	allow := strings.TrimSpace(r.FormValue("allowlist"))
	for _, f := range strings.FieldsFunc(allow, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == '\r' || r == '\t' }) {
		if len(parseCIDRList(f)) == 0 {
			a.setFlash(w, "err", c.T("security.err_allowlist_entry", "entry", strconv.Quote(f)))
			redirectBack(w, r, "/admin/security")
			return
		}
	}
	dnsbl := strings.TrimSpace(r.FormValue("dnsbl"))
	if dnsbl == "" {
		dnsbl = "off"
	}
	action := "score"
	if r.FormValue("dnsbl_action") == "reject" {
		action = "reject"
	}
	resolver := "system"
	if r.FormValue("dnsbl_resolver") == "configured" {
		resolver = "configured"
	}
	st := a.store
	st.Set("spam_dnsbl", dnsbl)
	st.Set("spam_dnsbl_action", action)
	st.Set("spam_dnsbl_resolver", resolver)
	st.Set("spam_greylist", bool01("greylist"))
	st.Set("spam_rdns", bool01("rdns"))
	st.Set("spam_rdns_reject", bool01("rdns_reject"))
	st.Set("spam_block_exec", bool01("block_exec"))
	st.Set("spam_junk_score", fmtScore(junk))
	st.Set("spam_reject_score", fmtScore(reject))
	st.Set("ip_allowlist", allow)
	a.guard.reload()
	a.setFlash(w, "ok", c.T("flash.saved"))
	redirectBack(w, r, "/admin/security")
}

// banReason shows the reasons the guard records (in English, for logs and the CLI) in
// the language of the web UI. A reason an administrator typed is shown as it is.
func (l *Locale) banReason(r string) string {
	if k, ok := banReasonKeys[r]; ok {
		return l.T(k)
	}
	return r
}

var banReasonKeys = map[string]string{
	defaultManualReason:                          "ban.manual",
	"repeated failed logins":                     "ban.failed_logins",
	"probing for addresses (unknown recipients)": "ban.probing",
	"trying to relay mail through this server":   "ban.relay",
	"sending mail rejected as spam":              "ban.spam",
	"abusing the SMTP protocol":                  "ban.smtp_abuse",
}

func (a *App) handleBanAdd(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	err := a.guard.BanManual(r.FormValue("ip"), strings.TrimSpace(r.FormValue("reason")))
	a.result(w, r, c, "/admin/security", err, c.T("security.banned"))
}

func (a *App) handleBanRemove(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	err := a.guard.Unban(r.FormValue("ip"))
	a.result(w, r, c, "/admin/security", err, c.T("security.unbanned"))
}

func (a *App) handleSenderBlockAdd(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	p := strings.ToLower(strings.TrimSpace(r.FormValue("pattern")))
	local, domain, ok := strings.Cut(p, "@")
	if !ok || !validDomain(domain) || strings.ContainsAny(local, " <>\"") {
		a.setFlash(w, "err", c.T("security.err_sender_pattern"))
		redirectBack(w, r, "/admin/security")
		return
	}
	a.result(w, r, c, "/admin/security", a.store.AddSenderBlock(p), c.T("security.sender_blocked"))
}

func (a *App) handleSenderBlockDelete(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	a.result(w, r, c, "/admin/security", a.store.DeleteSenderBlock(formID(r, "id")), c.T("flash.removed"))
}

// ---------- storage & backups ----------

type backupFile struct {
	Name string
	Size int64
	Time time.Time
}

func (a *App) handleStorage(w http.ResponseWriter, r *http.Request, c *reqCtx) {
	st := a.store
	var msgs, users int
	var bytes int64
	st.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size),0) FROM messages`).Scan(&msgs, &bytes)
	var blobs int
	var blobBytes int64
	// Distinct message files: identical mail to several recipients is stored once.
	st.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(s),0) FROM (SELECT blob_id, MAX(size-length(hdr_prefix)) AS s FROM messages GROUP BY blob_id)`).Scan(&blobs, &blobBytes)
	users = st.CountUsers()
	var dbSize int64
	for _, suffix := range []string{"", "-wal"} {
		if fi, err := os.Stat(filepath.Join(st.dir, "domailm.db"+suffix)); err == nil {
			dbSize += fi.Size()
		}
	}
	var backups []backupFile
	if entries, err := os.ReadDir(filepath.Join(st.dir, "backups")); err == nil {
		for _, e := range entries {
			if fi, err := e.Info(); err == nil && !e.IsDir() {
				backups = append(backups, backupFile{e.Name(), fi.Size(), fi.ModTime()})
			}
		}
		sort.Slice(backups, func(i, j int) bool { return backups[i].Time.After(backups[j].Time) })
	}
	free, freeOK := diskFree(st.dir)
	v, _ := userVersion(st.db)
	a.render(w, r, c, "storage", &pageData{Title: c.T("nav.storage"), Nav: "storage", D: map[string]any{
		"Backend": st.GetDefault("storage_backend", "local"), "BackendName": st.blobs.Name(),
		"DataDir": st.dir, "Messages": msgs, "Bytes": bytes, "Blobs": blobs, "BlobBytes": blobBytes, "Users": users,
		"DBSize": dbSize, "Free": int64(free), "FreeOK": freeOK, "LowDisk": freeOK && free < minFreeDisk*4,
		"Pending": st.PendingIndex(), "Schema": v, "Version": version, "Backups": backups,
		"MaxMB": a.cfg.MaxMessageBytes >> 20,
	}})
}
