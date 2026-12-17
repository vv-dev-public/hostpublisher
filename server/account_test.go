package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	hp "hostpublisher/internal"
)

func TestRegistrationAndRotation(t *testing.T) {
	a, b := fixture(t)
	a.ready = make(chan struct{})
	a.entries = []Entry{{"https://edge.hp.test", strings.Repeat("a", 32)}}
	const origin = "https://admin.hp.test"
	auth, token, err := a.authentication(time.Hour)
	must(t, err)
	h := a.handler(origin, auth)
	cookie, csrf := "", ""
	call := func(path string, body any, code int) string {
		t.Helper()
		method := "POST"
		if body == nil {
			method = "GET"
		}
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, origin+path, bytes.NewReader(raw))
		r.Header.Set("Origin", origin)
		r.Header.Set("Cookie", cookie)
		r.Header.Set("X-CSRF", csrf)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: got %d want %d", path, w.Code, code)
		}
		if c := w.Result().Cookies(); len(c) > 0 {
			cookie = c[0].String()
		}
		if v := w.Header().Get("X-CSRF"); v != "" {
			csrf = v
		}
		return w.Body.String()
	}
	pass := random()
	c := credentials{Username: "operator", Password: pass, Token: token}
	auth.deadline = time.Now().Add(-time.Second)
	call("/setup", c, 403)
	auth.deadline = time.Now().Add(time.Minute)
	call("/setup", credentials{Username: "admin", Password: token, Token: token}, 400)
	call("/setup", credentials{Username: "admin", Password: "Password123456789!", Token: token}, 400)
	call("/setup", credentials{Username: "admin", Password: pass, Token: random()}, 403)
	select {
	case <-a.ready:
		t.Fatal("premature publication")
	default:
	}
	call("/setup", c, 204)
	select {
	case <-a.ready:
	default:
		t.Fatal("not activated")
	}
	call("/setup", c, 403)
	call("/state", nil, 200)
	must(t, a.save(0, b, "edit"))
	old := bytes.Clone(testKey(t, a, allID))
	fp := verificationKey(a.sign)
	download := map[string]string{"Group": allID, "Base": a.entries[0].Base}
	call("/client-config", map[string]string{"Group": allID, "Base": "https://other.hp.test"}, 400)
	before := call("/client-config", download, 200)
	if !strings.Contains(before, base64.StdEncoding.EncodeToString(old)) {
		t.Fatal("missing key")
	}
	call("/rotate", map[string]any{"Group": allID, "Current": pass, "Revision": 0}, 409)
	call("/rotate", map[string]any{"Group": allID, "Current": "wrong", "Revision": 1}, 403)
	if !bytes.Equal(old, testKey(t, a, allID)) {
		t.Fatal("unauthorized rotation")
	}
	beforeLive := *a.live.Load()
	call("/rotate", map[string]any{"Group": allID, "Current": pass, "Revision": 1}, 204)
	after := call("/client-config", download, 200)
	if after == before || !strings.Contains(after, base64.StdEncoding.EncodeToString(testKey(t, a, allID))) || verificationKey(a.sign) != fp {
		t.Fatal("rotation")
	}
	for _, path := range []string{"/state"} {
		response := call(path, nil, 200)
		for _, secret := range []string{pass, token, base64.StdEncoding.EncodeToString(testKey(t, a, allID))} {
			if strings.Contains(response, secret) {
				t.Fatal("secret exposed")
			}
		}
	}
	st, err := a.state()
	must(t, err)
	if st.Revision != 2 || len(st.Status) != 4 {
		t.Fatal("rotation coverage")
	}
	for _, p := range st.Status {
		if bytes.Equal(beforeLive[p.Path], p.Object) == (len(p.Path) == 71) {
			t.Fatal("wrong group rotated")
		}
		if _, err := hp.Open(p.Object, p.Path, testKey(t, a, p.Path), a.sign.Public().(ed25519.PublicKey)); err != nil {
			t.Fatal("wrong new PSK")
		}
		if _, err := hp.Open(p.Object, p.Path, old, a.sign.Public().(ed25519.PublicKey)); err == nil {
			t.Fatal("old PSK works")
		}
	}
	previousCookie := cookie
	next := random()
	call("/account", credentials{Current: pass, Username: "owner", Password: next}, 204)
	cookie = previousCookie
	call("/state", nil, 401)
	call("/login", credentials{Username: "operator", Password: pass}, 401)
	call("/login", credentials{Username: "owner", Password: next}, 204)
	key := bytes.Clone(testKey(t, a, allID))
	must(t, a.db.Close())
	must(t, a.open(false))
	_, again, e := a.authentication(time.Hour)
	must(t, e)
	if again != "" || !bytes.Equal(testKey(t, a, allID), key) {
		t.Fatal("restart lost credentials")
	}
	must(t, a.resetAccount())
	_, replacement, e := a.authentication(time.Hour)
	must(t, e)
	if replacement == "" || replacement == token || !bytes.Equal(key, testKey(t, a, allID)) {
		t.Fatal("reset")
	}
}

func TestStartupSafety(t *testing.T) {
	a := &App{dir: t.TempDir()}
	if a.openData(false) == nil {
		t.Fatal("reset initialized empty volume")
	}
	must(t, os.WriteFile(a.dir+"/existing", nil, 0600))
	if a.openData(true) == nil {
		t.Fatal("nonempty volume")
	}
	a.dir = t.TempDir()
	must(t, a.openData(true))
	if len(testKey(t, a, allID)) != 32 || bytes.Equal(testKey(t, a, allID), a.sign.Seed()) {
		t.Fatal("invalid key")
	}
	_, e := a.db.Exec("update keys set psk=randomblob(32)")
	must(t, e)
	must(t, a.db.Close())
	if a.openData(true) == nil {
		t.Fatal("damaged security data")
	}
}

func TestRotateRollbackAndComments(t *testing.T) {
	a, b := fixture(t)
	objects, e := b.renderWithComments([]string{"first", "second"})
	must(t, e)
	for _, data := range objects {
		if !hp.Valid(data) || !bytes.HasPrefix(data, []byte("# first\n# second\n")) {
			t.Fatal("missing comments")
		}
	}
	if _, e = b.renderWithComments([]string{"bad\n192.0.2.2 injectable.test"}); e == nil {
		t.Fatal("comment injection")
	}
	if _, e = b.renderWithComments([]string{strings.Repeat("x", hp.Max)}); e == nil {
		t.Fatal("comment overflow")
	}
	must(t, a.save(0, b, "edit"))
	_, e = a.db.Exec("create trigger stop before insert on publications begin select raise(abort,'stop');end")
	must(t, e)
	key := bytes.Clone(testKey(t, a, allID))
	if a.save(1, b, "rotate:ALL") == nil {
		t.Fatal("expected error")
	}
	st, e := a.state()
	must(t, e)
	if st.Revision != 1 || !bytes.Equal(key, testKey(t, a, allID)) {
		t.Fatal("partial rotation")
	}
	must(t, a.db.Close())
	must(t, a.open(false))
	if !bytes.Equal(key, testKey(t, a, allID)) {
		t.Fatal("partial key persisted")
	}
}

func TestServerConfig(t *testing.T) {
	file := t.TempDir() + "/server.yaml"
	const cfg = "base_url: http://origin.hp.test\nbackup: {password: example-password-123}\ncloudflare:\n  enabled: true\n  entries:\n  - base_url: https://edge.hp.test\n    origin: local\n    zone_id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	for _, version := range []string{"", "version: 1.2.3\n", "version: 2.1.0\n", "version: 1.1\n"} {
		must(t, os.WriteFile(file, []byte(version+cfg), 0600))
		if new(App).configure(file) != hp.ErrVersion {
			t.Fatal("invalid version")
		}
	}
	for _, extra := range []string{"", "psk: obsolete\n", "  token: mock\n"} {
		must(t, os.WriteFile(file, []byte("version: \"1.1.12\"\n"+cfg+extra), 0600))
		a := new(App)
		err := a.configure(file)
		if (err == nil) != (extra == "  token: mock\n") || err == nil && a.token != "mock" {
			t.Fatal("CF token handling")
		}
	}
}

func TestExampleAndOrigins(t *testing.T) {
	const file = "../server.example.yaml"
	if _, e := os.Stat(file); os.IsNotExist(e) {
		t.Skip("local example unavailable")
	}
	a := new(App)
	must(t, a.configure(file))
	if len(a.bases()) != 1 || a.token != "" {
		t.Fatal("disabled cloud active")
	}
	cfg := t.TempDir() + "/server.yaml"
	for _, origin := range []string{"s3", "unknown", "local"} {
		raw := "version: 1.1.9\nbase_url: http://local.test\nbackup: {password: example-password-123}\ncloudflare:\n  enabled: true\n  token: mock\n  entries:\n    - base_url: https://cdn.test\n      zone_id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n      origin: " + origin
		must(t, os.WriteFile(cfg, []byte(raw), 0600))
		if (new(App).configure(cfg) == nil) != (origin == "local") {
			t.Fatal(origin)
		}
	}
}
