package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestManagement(t *testing.T) {
	a, b := fixture(t)
	const origin = "https://admin.hp.test"
	auth, token, err := a.authentication(time.Hour)
	must(t, err)
	pass := random()
	loginBody := `{"Username":"admin","Password":"` + pass + `"}`
	h := a.handler(origin, auth)
	cookie, csrf := "", ""
	call := func(path, body, source string, want int) *httptest.ResponseRecorder {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("Origin", source)
		r.Header.Set("Cookie", cookie)
		r.Header.Set("X-CSRF", csrf)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response %s %d", path, w.Code)
		}
		return w
	}
	call("/state", "", origin, 401)
	call("/login", loginBody, "https://other.hp.test", 403)
	setup := `{"Username":"admin","Password":"` + pass + `","Token":"` + token + `"}`
	call("/setup", setup, origin, 204)
	call("/setup", setup, origin, 403)
	login := call("/login", loginBody, origin, 204).Result().Cookies()[0]
	if !login.Secure || !login.HttpOnly || login.SameSite != http.SameSiteStrictMode || login.Domain != "" {
		t.Fatal("cookie")
	}
	cookie = login.String()
	call("/commit", "{}", origin, 403)
	a.origin = "https://origin.hp.test"
	a.entries = []Entry{{"https://a.hp.test", "zone-a"}, {"https://direct.hp.test", ""}, {a.origin, "zone-c"}, {"https://b.hp.test", "zone-b"}}
	state := call("/state", "", origin, 200)
	a.entries = nil
	csrf = state.Header().Get("X-CSRF")
	var exposed struct {
		VerificationKey VerificationKey
		ClientEntries   []string
	}
	must(t, json.Unmarshal(state.Body.Bytes(), &exposed))
	if strings.Join(exposed.ClientEntries, ",") != "https://origin.hp.test,https://a.hp.test,https://b.hp.test" {
		t.Fatal("unexpected client entries")
	}
	if exposed.VerificationKey != verificationKey(a.sign) {
		t.Fatal("missing verification key")
	}
	call("/commit", "{}", "https://other.hp.test", 403)
	b.Records[0].Enabled = false
	b.Records[0].Comment = "<script>example</script>"
	must(t, a.save(0, b, "edit"))
	call("/backup", "", origin, 404)
	backup := call("/state", "", origin, 200).Body.Bytes()
	for _, v := range [][]byte{a.sign.Seed(), a.sign, testKey(t, a, allID)} {
		secret := []byte(base64.StdEncoding.EncodeToString(v))
		if bytes.Contains(state.Body.Bytes(), secret) || bytes.Contains(backup, secret) {
			t.Fatal("exposed secret")
		}
	}
	if bytes.Contains(backup, []byte(pass)) || bytes.Contains(backup, []byte("<script>")) {
		t.Fatal("export")
	}
	command := func(c Change) string { raw, _ := json.Marshal(c); return string(raw) }
	c := Change{Action: "import", Revision: 1, Groups: []string{b.Groups[1].ID}, Text: "192.0.2.8 ok.hp.test\n2001:db8::2 api.hp.test"}
	call("/commit", command(c), origin, 400)
	if !bytes.Equal(backup, call("/state", "", origin, 200).Body.Bytes()) {
		t.Fatal("partial import")
	}
	c.Text = "192.0.2.1 api.hp.test extra.hp.test # note"
	call("/preview", command(c), origin, 200)
	call("/commit", command(c), origin, 204)
	call("/commit", command(c), origin, 409)
	st, e := a.state()
	must(t, e)
	if st.Records[0].Enabled || st.Records[0].Comment != b.Records[0].Comment || len(st.Records) != 4 {
		t.Fatal("merge")
	}
	call("/commit", command(Change{Revision: 2, Action: "remove", ID: b.Groups[0].ID}), origin, 400)
	auth.Lock()
	for id, s := range auth.sessions {
		s.authenticated = time.Now().Add(-16 * time.Minute)
		auth.sessions[id] = s
	}
	auth.Unlock()
	call("/client-config", "{}", origin, 401)
	call("/backup-now", "{}", origin, 401)
	call("/commit", command(Change{Revision: 2, Action: "republish"}), origin, 401)
	call("/logout", "{}", origin, 204)
	call("/backup", "", origin, 401)
	h = a.adminWithTTL(origin, -1)
	cookie = call("/login", loginBody, origin, 204).Result().Cookies()[0].String()
	call("/backup", "", origin, 401)
	h = a.admin(origin)
	call("/state", "", origin, 401)
	for range 5 {
		call("/login", `{"Username":"admin","Password":"wrong"}`, origin, 401)
	}
	call("/login", loginBody, origin, 429)
}

func TestGroupImportBatch(t *testing.T) {
	a, b := fixture(t)
	must(t, a.save(0, b, "edit"))
	s, e := a.state()
	must(t, e)
	r := s.Records[0]
	must(t, s.apply(Change{Action: "disable", IDs: []string{r.id()}}))
	must(t, s.importHosts("192.0.2.9 API.hp.test.\n192.0.2.9 api.hp.test", r.Groups))
	if len(s.Records) != 3 || s.Records[0].Address != "192.0.2.9" {
		t.Fatal("overwrite")
	}
	must(t, a.save(1, s.Backup, "edit"))
	must(t, s.apply(Change{Action: "enable", IDs: []string{r.id()}}))
	if a.save(2, s.Backup, "edit") == nil {
		t.Fatal("enabled conflicting record")
	}
	s, e = a.state()
	must(t, e)
	if s.Revision != 2 || s.Records[0].Enabled {
		t.Fatal("partial commit")
	}
}

func TestIdleSession(t *testing.T) {
	a, _ := fixture(t)
	const origin = "http://admin.hp.test"
	auth, _, err := a.authentication(8 * time.Hour)
	must(t, err)
	h := a.handler(origin, auth)
	now := time.Now()
	s := session{csrf: "csrf", authenticated: now.Add(-59 * time.Minute), idleUntil: now.Add(time.Minute), expires: now.Add(7 * time.Hour)}
	auth.sessions["test"] = s
	call := func(method, path, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, nil)
		r.AddCookie(&http.Cookie{Name: "hp-session", Value: "test"})
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF", token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d", method, path, w.Code, want)
		}
		return w.Header().Get("X-Session-Remaining-Ms")
	}
	call("GET", "/state", "", 200)
	call("POST", "/activity", "wrong", 403)
	if auth.sessions["test"] != s {
		t.Fatal("poll or invalid token renewed session")
	}
	start := time.Now()
	call("POST", "/activity", s.csrf, 204)
	renewed := auth.sessions["test"]
	if renewed.idleUntil.Before(start.Add(time.Hour)) || renewed.idleUntil.After(time.Now().Add(time.Hour)) || renewed.authenticated != s.authenticated || renewed.expires != s.expires {
		t.Fatal("incorrect renewal")
	}
	call("POST", "/client-config", s.csrf, 401)
	s.expires = time.Now().Add(30 * time.Second)
	auth.sessions["test"] = s
	left, err := strconv.Atoi(call("POST", "/activity", s.csrf, 204))
	must(t, err)
	if left <= 0 || left > 30000 {
		t.Fatal("absolute limit not enforced")
	}
	for _, path := range []string{"/activity", "/commit", "/state"} {
		s.idleUntil = time.Now()
		auth.sessions["test"] = s
		method := "POST"
		if path == "/state" {
			method = "GET"
		}
		call(method, path, s.csrf, 401)
		if _, ok := auth.sessions["test"]; ok {
			t.Fatal("expired session retained")
		}
	}
}
