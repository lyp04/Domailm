package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The web UI's text lives in message catalogs, one JSON file per language in locales/,
// named after the language's BCP 47 tag and keyed by message ID ("settings.title").
//
//   - A message may contain {name} placeholders, filled from name/value pairs passed to
//     T or to the template function t.
//   - A message whose ID ends in "_html" is markup. It comes from this repository, never
//     from users; the values filled into it are escaped.
//   - A message can be an object {"one": "...", "other": "..."} instead of a string. The
//     "one" form is used when the placeholder n is 1. Languages without plural forms
//     just use a string.
//   - IDs starting with "fmt." hold Go time layouts and number separators.
//
// SMTP replies, log lines and the command line stay in English and do not use the
// catalogs.

//go:embed locales/*.json
var localeFS embed.FS

const (
	defaultLang = "en"
	langCookie  = "domailm_lang"
)

// Locale is one language of the UI.
type Locale struct {
	Tag  string // BCP 47 tag, as used in <html lang>
	Name string // the language's own name, for the language menu
	msgs map[string]message
}

type message struct{ one, other string }

func (m *message) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &m.other)
	}
	var forms struct{ One, Other string }
	if err := json.Unmarshal(b, &forms); err != nil {
		return err
	}
	if forms.Other == "" {
		return errors.New(`plural message without an "other" form`)
	}
	m.one, m.other = forms.One, forms.Other
	return nil
}

var (
	locales   = map[string]*Locale{} // by tag
	languages []*Locale              // in menu order: the default first, then by tag
)

func init() {
	files, _ := fs.Glob(localeFS, "locales/*.json")
	for _, f := range files {
		data, err := localeFS.ReadFile(f)
		if err != nil {
			panic(err)
		}
		l := &Locale{Tag: strings.TrimSuffix(path.Base(f), ".json")}
		if err := json.Unmarshal(data, &l.msgs); err != nil {
			panic(fmt.Sprintf("%s: %v", f, err))
		}
		l.Name = l.msgs["lang.name"].other
		locales[l.Tag] = l
		languages = append(languages, l)
	}
	if locales[defaultLang] == nil {
		panic("no catalog for the default language " + defaultLang)
	}
	sort.Slice(languages, func(i, j int) bool {
		if (languages[i].Tag == defaultLang) != (languages[j].Tag == defaultLang) {
			return languages[i].Tag == defaultLang
		}
		return languages[i].Tag < languages[j].Tag
	})
}

// T returns the message key in this language, falling back to the default language and
// then to the key itself. args are name/value pairs for the placeholders.
func (l *Locale) T(key string, args ...any) string {
	return l.format(key, args, false)
}

func (l *Locale) format(key string, args []any, html bool) string {
	m, ok := l.msgs[key]
	if !ok {
		if m, ok = locales[defaultLang].msgs[key]; !ok {
			return key
		}
	}
	s := m.other
	if m.one != "" {
		for i := 0; i+1 < len(args); i += 2 {
			if args[i] == "n" && fmt.Sprint(args[i+1]) == "1" {
				s = m.one
			}
		}
	}
	if !strings.Contains(s, "{") {
		return s
	}
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '{')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '}')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		b.WriteString(s[:i])
		if v, ok := lookupArg(args, name); ok {
			v := l.arg(v)
			if html {
				if h, ok := v.(template.HTML); ok {
					b.WriteString(string(h))
				} else {
					b.WriteString(template.HTMLEscapeString(fmt.Sprint(v)))
				}
			} else {
				b.WriteString(fmt.Sprint(v))
			}
		} else {
			b.WriteString(s[i : i+2+j])
		}
		s = s[i+2+j:]
	}
	b.WriteString(s)
	return b.String()
}

func lookupArg(args []any, name string) (any, bool) {
	for i := 0; i+1 < len(args); i += 2 {
		if args[i] == name {
			return args[i+1], true
		}
	}
	return nil, false
}

// arg formats a placeholder value the way this language writes it. Integers are left
// alone (they may be IDs or ports); counts that can grow large go through Num first.
func (l *Locale) arg(v any) any {
	switch x := v.(type) {
	case time.Time:
		return l.DateTime(x)
	case error:
		return l.Err(x)
	}
	return v
}

// tmpl is the template function t: {{t "key" "name" value ...}}. The key may also be an
// error, whose text is translated when it is a msgError.
func (l *Locale) tmpl(key any, args ...any) (any, error) {
	if len(args)%2 != 0 {
		return nil, fmt.Errorf("t %v: odd number of arguments", key)
	}
	switch k := key.(type) {
	case string:
		if strings.HasSuffix(k, "_html") {
			return template.HTML(l.format(k, args, true)), nil
		}
		return l.T(k, args...), nil
	case error:
		return l.Err(k), nil
	}
	return nil, fmt.Errorf("t: key of type %T", key)
}

// msgError is an error meant for the person using the web UI. Error gives the English
// text, for logs; Locale.Err gives it in the reader's language.
type msgError struct {
	key  string
	args []any
}

func errMsg(key string, args ...any) error { return &msgError{key, args} }

func (e *msgError) Error() string { return locales[defaultLang].T(e.key, e.args...) }

// Err returns the text of err in this language.
func (l *Locale) Err(err error) string {
	var m *msgError
	if errors.As(err, &m) {
		return l.T(m.key, m.args...)
	}
	return err.Error()
}

// storedMsg encodes a message for the database, so that it is shown in the language of
// whoever reads it later rather than in a language fixed when it was written. Stored
// prints it; text that was not encoded this way is shown as it is.
func storedMsg(key string, args ...string) string {
	b, _ := json.Marshal(append([]string{key}, args...))
	return storedPrefix + string(b)
}

const storedPrefix = "\x01i18n:"

// Stored returns text written by storedMsg in this language.
func (l *Locale) Stored(s string) string {
	rest, ok := strings.CutPrefix(s, storedPrefix)
	if !ok {
		return s
	}
	var parts []string
	if json.Unmarshal([]byte(rest), &parts) != nil || len(parts) == 0 {
		return s
	}
	args := make([]any, len(parts)-1)
	for i, p := range parts[1:] {
		args[i] = p
	}
	return l.T(parts[0], args...)
}

// ---------- dates and numbers ----------

// Time is the short form used in lists: the time for today, the date otherwise.
func (l *Locale) Time(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	now := time.Now()
	if y, m, d := t.Date(); y == now.Year() && m == now.Month() && d == now.Day() {
		return t.Format(l.T("fmt.time"))
	}
	if t.Year() == now.Year() {
		return t.Format(l.T("fmt.month_day_time"))
	}
	return t.Format(l.T("fmt.date"))
}

// Date is a calendar date.
func (l *Locale) Date(t time.Time) string { return t.Format(l.T("fmt.date")) }

// DateTime is a date with the time of day, without seconds.
func (l *Locale) DateTime(t time.Time) string { return t.Format(l.T("fmt.date_time")) }

// FullTime is a timestamp with seconds and time zone.
func (l *Locale) FullTime(t time.Time) string { return t.Format(l.T("fmt.full_time")) }

// Num writes an integer with thousands separators.
func (l *Locale) Num(n int64) string {
	if n > -10000 && n < 10000 {
		return strconv.FormatInt(n, 10) // 1234, not 1,234
	}
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	sep := l.T("fmt.thousands_sep")
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteString(sep)
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---------- choosing the language ----------

// requestLocale picks the language for a request: the signed-in user's preference, then
// the language cookie (set on the sign-in page, and by the settings page), then the
// browser's Accept-Language, then English.
func (a *App) requestLocale(r *http.Request, u *User) *Locale {
	if u != nil {
		if l := locales[u.Lang]; l != nil {
			return l
		}
	}
	if ck, err := r.Cookie(langCookie); err == nil {
		if l := locales[ck.Value]; l != nil {
			return l
		}
	}
	return acceptLocale(r)
}

// acceptLocale picks the language from the Accept-Language header alone.
func acceptLocale(r *http.Request) *Locale {
	for _, tag := range parseAcceptLanguage(r.Header.Get("Accept-Language")) {
		if l := matchLocale(tag); l != nil {
			return l
		}
	}
	return locales[defaultLang]
}

// parseAcceptLanguage returns the language ranges of an Accept-Language header, most
// preferred first, without those the client refuses (q=0).
func parseAcceptLanguage(h string) []string {
	type pref struct {
		tag string
		q   float64
	}
	var prefs []pref
	parts := strings.SplitN(h, ",", 33)
	if len(parts) > 32 {
		parts = parts[:32] // enough for any real browser; bounds the work on hostile input
	}
	for _, part := range parts {
		tag, params, _ := strings.Cut(part, ";")
		tag = strings.TrimSpace(tag)
		if tag == "" || len(tag) > 35 {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || f < 0 || f > 1 {
					f = 0
				}
				q = f
			}
		}
		if q > 0 {
			prefs = append(prefs, pref{tag, q})
		}
	}
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	out := make([]string, len(prefs))
	for i, p := range prefs {
		out[i] = p.tag
	}
	return out
}

// matchLocale finds the catalog for a language range: the exact tag, or else one for
// the same language (zh-TW and zh-Hans get zh-CN, en-GB gets en).
func matchLocale(tag string) *Locale {
	for _, l := range languages {
		if strings.EqualFold(l.Tag, tag) {
			return l
		}
	}
	base, _, _ := strings.Cut(tag, "-")
	for _, l := range languages {
		if lb, _, _ := strings.Cut(l.Tag, "-"); strings.EqualFold(lb, base) {
			return l
		}
	}
	return nil
}

// handleLang sets the language from the switcher on the sign-in pages and the settings
// page. An empty lang means "follow the browser". For a signed-in user it is saved as
// their preference; the cookie keeps it for pages shown before signing in.
func (a *App) handleLang(w http.ResponseWriter, r *http.Request) {
	tag := r.FormValue("lang")
	l := locales[tag]
	if tag != "" && l == nil {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	if l != nil {
		http.SetCookie(w, &http.Cookie{Name: langCookie, Value: l.Tag, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, Secure: a.isHTTPS(r), SameSite: http.SameSiteLaxMode})
	} else {
		http.SetCookie(w, &http.Cookie{Name: langCookie, Path: "/", MaxAge: -1})
		l = acceptLocale(r)
	}
	if c := a.currentUser(r); c != nil {
		if err := a.store.SetUserLang(c.User.ID, tag); err != nil {
			a.setFlash(w, "err", l.Err(err))
		} else {
			a.setFlash(w, "ok", l.T("settings.lang.saved"))
		}
	}
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
