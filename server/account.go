package main

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	hp "hostpublisher/internal"
)

const securitySchema = `
CREATE TABLE security(
 id INTEGER PRIMARY KEY CHECK(id=1),
 pending INTEGER NOT NULL DEFAULT 1 CHECK(pending IN (0,1)),
 username TEXT NOT NULL DEFAULT '',
 credential BLOB NOT NULL DEFAULT X'',
 CHECK((pending=1 AND username='' AND length(credential)=0) OR
       (pending=0 AND length(username)>0 AND length(credential)=64))
);
PRAGMA user_version=4;`

const sessionIdle = time.Hour

// Additional factors can be required here without changing cookie issuance.
type session struct {
	csrf                              string
	expires, authenticated, idleUntil time.Time
}

func (s session) deadline() time.Time {
	if s.idleUntil.Before(s.expires) {
		return s.idleUntil
	}
	return s.expires
}

type Auth struct {
	sync.Mutex
	sessions   map[string]session
	attempts   []time.Time
	user       string
	hash       []byte
	canRestore bool
	tokenHash  string
	deadline   time.Time
	ttl        time.Duration
}

type credentials struct {
	Username, Password, Token, Current string
}

func hashPassword(b, salt []byte) []byte { return argon2.IDKey(b, salt, 3, 64*1024, 2, 32) }

func validateAccount(user, password string) error {
	if user == "" || strings.TrimSpace(user) != user || utf8.RuneCountInString(user) > 64 || strings.IndexFunc(user, unicode.IsControl) >= 0 {
		return fmt.Errorf("Enter a username of 1–64 characters without surrounding spaces.")
	}
	p := strings.ToLower(strings.TrimSpace(password))
	if utf8.RuneCountInString(p) < 15 || len(password) > 1024 || p == strings.ToLower(user) || strings.IndexFunc(password, unicode.IsControl) >= 0 {
		return fmt.Errorf("Use at least 15 characters, different from your username.")
	}
	stem := strings.Trim(p, "0123456789!@#$%^&*._-")
	for _, word := range []string{"password", "changeme", "qwerty", "letmein", "administrator", "hostpublisher", "1234567890", "abcdef", "admin", strings.ToLower(user)} {
		if stem == word || stem == "" {
			return fmt.Errorf("Choose a less predictable password.")
		}
	}
	for n := 1; n <= 10; n++ {
		if len(p) > n && p[n:] == p[:len(p)-n] {
			return fmt.Errorf("Avoid repeated characters or patterns.")
		}
	}
	return nil
}

func (a *App) resetAccount() error {
	res, e := a.db.Exec("update security set pending=1, username='', credential=X'' where id=1 and pending=0")
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return hp.Invalid
	}
	return nil
}

func (a *App) authentication(ttl time.Duration) (*Auth, string, error) {
	auth := &Auth{sessions: map[string]session{}, ttl: ttl}
	var pending int
	if e := a.db.QueryRow("select pending,username,credential from security where id=1").Scan(&pending, &auth.user, &auth.hash); e != nil {
		return nil, "", e
	}
	if pending == 1 && auth.user == "" && len(auth.hash) == 0 {
		if e := a.db.QueryRow("select initialized=0 from meta").Scan(&auth.canRestore); e != nil {
			return nil, "", e
		}
		token := random()
		auth.tokenHash = digest([]byte(token))
		auth.deadline = time.Now().Add(15 * time.Minute)
		return auth, token, nil
	}
	if pending != 0 || auth.user == "" || len(auth.hash) != 64 {
		return nil, "", hp.Invalid
	}
	return auth, "", nil
}

func (auth *Auth) check(password string) bool {
	return len(auth.hash) == 64 && subtle.ConstantTimeCompare(hashPassword([]byte(password), auth.hash[:32]), auth.hash[32:]) == 1
}

func (auth *Auth) allow(now time.Time) bool {
	for len(auth.attempts) > 0 && now.Sub(auth.attempts[0]) >= time.Minute {
		auth.attempts = auth.attempts[1:]
	}
	if len(auth.attempts) >= 5 {
		return false
	}
	auth.attempts = append(auth.attempts, now)
	return true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if e != nil || decode(b, v) != nil {
		http.Error(w, "Invalid request", 400)
		return false
	}
	return true
}

func (auth *Auth) account(a *App, w http.ResponseWriter, r *http.Request) {
	var c credentials
	if !readJSON(w, r, &c) {
		return
	}
	auth.Lock()
	defer auth.Unlock()
	now := time.Now()
	if r.URL.Path == "/setup" && auth.tokenHash == "" {
		w.WriteHeader(403)
		return
	}
	if !auth.allow(now) {
		w.WriteHeader(429)
		return
	}
	switch r.URL.Path {
	case "/setup":
		if auth.tokenHash == "" || !now.Before(auth.deadline) || subtle.ConstantTimeCompare([]byte(auth.tokenHash), []byte(digest([]byte(c.Token)))) != 1 {
			http.Error(w, "Invalid or expired setup token. Check the most recent server logs.", 403)
			return
		}
	case "/login":
		if !auth.check(c.Password) || c.Username != auth.user {
			w.WriteHeader(401)
			return
		}
	case "/account":
		if !auth.check(c.Current) {
			http.Error(w, "Incorrect current password.", 403)
			return
		}
	}
	if r.URL.Path != "/login" {
		if r.URL.Path == "/setup" && c.Token == c.Password {
			http.Error(w, "Choose a password different from the setup token.", 400)
			return
		}
		if e := validateAccount(c.Username, c.Password); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		salt := newKey()
		hash := append(salt, hashPassword([]byte(c.Password), salt)...)
		setup := r.URL.Path == "/setup"
		tx, e := a.db.Begin()
		if e != nil {
			w.WriteHeader(500)
			return
		}
		defer tx.Rollback()
		res, e := tx.Exec("update security set username=?,credential=?,pending=0 where id=1 and pending=?", c.Username, hash, setup)
		if e != nil {
			w.WriteHeader(500)
			return
		}
		if n, _ := res.RowsAffected(); n != 1 {
			w.WriteHeader(409)
			return
		}
		if _, e = tx.Exec("update meta set initialized=1"); e != nil || tx.Commit() != nil {
			w.WriteHeader(500)
			return
		}
		auth.canRestore = false
		if !setup || a.ready == nil {
			a.schedule(true)
		}
		auth.user, auth.hash, auth.tokenHash = c.Username, hash, ""
		clear(auth.sessions)
		if setup && a.ready != nil {
			close(a.ready)
		}
	}
	auth.attempts = nil
	for id, s := range auth.sessions {
		if !now.Before(s.deadline()) {
			delete(auth.sessions, id)
		}
	}
	id := random()
	auth.sessions[id] = session{csrf: random(), expires: now.Add(auth.ttl), authenticated: now, idleUntil: now.Add(sessionIdle)}
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: id, Path: "/", Secure: secure(r), HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	w.WriteHeader(204)
}

func (auth *Auth) rotate(a *App, w http.ResponseWriter, r *http.Request) {
	var c struct {
		Group    string
		Current  string
		Revision int64
	}
	if !readJSON(w, r, &c) {
		return
	}
	auth.Lock()
	defer auth.Unlock()
	if !auth.allow(time.Now()) {
		w.WriteHeader(429)
		return
	}
	if !auth.check(c.Current) {
		http.Error(w, "Incorrect current password.", 403)
		return
	}
	st, e := a.state()
	if e == nil && st.Revision != c.Revision {
		e = conflict
	}
	if e == nil && !slices.ContainsFunc(st.Groups, func(g Group) bool { return g.ID == c.Group }) {
		w.WriteHeader(400)
		return
	}
	if e == nil {
		e = a.save(st.Revision, st.Backup, "rotate:"+c.Group)
	}
	if e == conflict {
		w.WriteHeader(409)
		return
	}
	if e != nil {
		w.WriteHeader(500)
		return
	}
	auth.attempts = nil
	w.WriteHeader(204)
}

func (a *App) clientConfig(w http.ResponseWriter, r *http.Request) {
	var c struct {
		Group, Base string
		Fallback    []string
	}
	if !readJSON(w, r, &c) {
		return
	}
	allowed := map[string]bool{}
	for _, base := range a.bases() {
		allowed[base] = true
	}
	for _, v := range append([]string{c.Base}, c.Fallback...) {
		if !allowed[v] {
			w.WriteHeader(400)
			return
		}
		delete(allowed, v)
	}
	var path string
	var k []byte
	var ms int64
	if a.db.QueryRow("select path,psk,published from groups join keys using(path) join publications using(path) where id=?", c.Group).Scan(&path, &k, &ms) != nil {
		w.WriteHeader(400)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="client.yaml"`)
	if c.Fallback == nil {
		c.Fallback = []string{}
	}
	fallback, _ := json.Marshal(c.Fallback)
	fmt.Fprintf(w, `version: %q
bootstrap_dns: []
base_url: %q
fallback: %s
download_path: %q
min_published: %d
psk: %q
signing_public_key: %q
interval_seconds: 5
dns:
  local_ttl: 10
  # Client 1.1.1+: uncomment to enable adaptive TTL for local records.
  # adaptive_ttl: true
  # max_adaptive_ttl: 120
  cache: true
  upstream: false
  upstream_servers: []
  private_domains: []
`, hp.Version, c.Base, fallback, path, ms, base64.StdEncoding.EncodeToString(k), verificationKey(a.sign).PublicKey)
}

func (a *App) bases() []string {
	var out []string
	if a.origin != "" {
		out = append(out, a.origin)
	}
	for _, e := range a.entries {
		if e.Zone != "" && e.Base != a.origin {
			out = append(out, e.Base)
		}
	}
	if a.cfg.S3.Enabled {
		out = append(out, a.cfg.S3.Public)
	}
	return out
}

func (a *App) adminWithTTL(origin string, ttl time.Duration) http.Handler {
	auth, token, e := a.authentication(ttl)
	if e != nil {
		return nil
	}
	if token != "" {
		log.Printf("INFO Initial setup required within 15 minutes. setup_token=%s", token)
	} else if a.ready != nil {
		close(a.ready)
	}
	return a.handler(origin, auth)
}

func (auth *Auth) status(w http.ResponseWriter) {
	auth.Lock()
	defer auth.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"restore": auth.canRestore, "setup": auth.tokenHash != "", "expired": auth.tokenHash != "" && !time.Now().Before(auth.deadline)})
}

func (s session) recent() bool { return time.Since(s.authenticated) < 15*time.Minute }
