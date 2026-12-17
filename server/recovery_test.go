package main

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	hp "hostpublisher/internal"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type exitOnClose struct{ io.ReadCloser }

func (exitOnClose) Close() error { os.Exit(22); return nil }

func mockApp(dir, cut string) *App {
	a := &App{dir: dir, entries: []Entry{{"https://edge.hp.test", "test"}}, origin: "https://origin.hp.test", api: "https://mock.hp.test"}
	a.http = &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		point := "verify"
		if r.Method == "POST" {
			point = "purge"
			io.WriteString(w, `{"success":true}`)
		} else {
			if r.URL.Host == "origin.hp.test" {
				point = "replace"
			}
			r.RequestURI = r.URL.Path
			a.download(w, r)
		}
		res := w.Result()
		if point == cut {
			res.Body = exitOnClose{res.Body}
		}
		return res, nil
	})}
	return a
}

func TestProcessRecovery(t *testing.T) {
	if cut := os.Getenv("HP_TEST_CUT"); cut != "" {
		a := mockApp(os.Getenv("HP_TEST_DB"), cut)
		must(t, a.open(true))
		g := group("West")
		must(t, a.save(0, Backup{2, append([]Group{g}, systemGroups()...), []Record{}}, "edit"))
		if cut == "commit" {
			os.Exit(22)
		}
		a.round()
		t.Fatal("missing cut")
	}
	for _, point := range []string{"commit", "purge", "verify"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestProcessRecovery$")
			cmd.Env = append(os.Environ(), "HP_TEST_DB="+dir, "HP_TEST_CUT="+point)
			if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 22 {
				t.Fatal("child did not exit at requested cut")
			}
			a := mockApp(dir, "")
			must(t, a.open(false))
			defer a.db.Close()
			s, e := a.state()
			must(t, e)
			must(t, a.save(s.Revision, s.Backup, "startup"))
			if a.round() != 0 {
				t.Fatal("pending")
			}
			s, e = a.state()
			must(t, e)
			p := s.Status[0]
			if !allDone(p) || !bytes.Equal((*a.live.Load())[p.Path], p.Object) || p.Tasks[0].LastVerified != digest(p.Object) {
				t.Fatal("recovery")
			}
		})
	}
}

func TestSimultaneousReads(t *testing.T) {
	a := mockApp(t.TempDir(), "")
	must(t, a.open(true))
	defer a.db.Close()
	g := group("East")
	b := Backup{2, append([]Group{g}, systemGroups()...), []Record{{"api.hp.test", "A", "192.0.2.1", "", true, []string{g.ID}}}}
	must(t, a.save(0, b, "edit"))
	a.round()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 150 {
			r := httptest.NewRequest("GET", g.Path, nil)
			w := httptest.NewRecorder()
			a.download(w, r)
			if w.Code != 200 || !hp.Verify(w.Body.Bytes(), g.Path, a.sign.Public().(ed25519.PublicKey)) {
				t.Error("mixed response")
				return
			}
		}
	}()
	for i := range 10 {
		b.Records[0].Address = []string{"192.0.2.2", "192.0.2.1"}[i%2]
		must(t, a.save(int64(i+1), b, "edit"))
		a.round()
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("read timeout")
	}
}

func TestMigration(t *testing.T) {
	a, b := fixture(t)
	second, _ := fixture(t)
	for _, app := range []*App{a, second} {
		app.entries = []Entry{{"https://edge.hp.test", ""}}
		must(t, app.save(0, b, "edit"))
	}
	left, e := a.state()
	must(t, e)
	right, e := second.state()
	must(t, e)
	for i, old := range left.Status {
		next := right.Status[i]
		if old.Hash != next.Hash || old.Path != next.Path || bytes.Equal(old.Object, next.Object) {
			t.Fatal("migration")
		}
		if _, e = hp.Open(next.Object, next.Path, testKey(t, a, old.Path), second.sign.Public().(ed25519.PublicKey)); e == nil {
			t.Fatal("old PSK")
		}
		if _, e = hp.Open(next.Object, next.Path, testKey(t, second, next.Path), a.sign.Public().(ed25519.PublicKey)); e == nil {
			t.Fatal("old public key")
		}
	}
	for i, g := range b.Groups[:2] {
		b.Groups[i].Path = group(g.Name).Path
	}
	must(t, second.save(1, b, "edit"))
	s, e := second.state()
	must(t, e)
	n := 0
	for _, p := range s.Status {
		if p.Object == nil {
			n++
		}
	}
	if n != 2 || len(s.Status) != 6 {
		t.Fatal("revocations")
	}
}

func TestHeadersAndStoreFailure(t *testing.T) {
	a := mockApp(t.TempDir(), "")
	must(t, a.open(true))
	defer a.db.Close()
	g := group("West")
	b := Backup{2, append([]Group{g}, systemGroups()...), []Record{{"api.hp.test", "A", "192.0.2.10", "", true, []string{g.ID}}}}
	must(t, a.save(0, b, "edit"))
	a.round()
	first := (*a.live.Load())[g.Path]
	check := func(method, path, header string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		if header != "" {
			r.Header.Set(header, "test")
		}
		w := httptest.NewRecorder()
		a.download(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("response")
		}
		if want == 200 {
			if w.Header().Get("Cloudflare-CDN-Cache-Control") != "public, max-age=86400" || w.Header().Get("Content-Encoding") != "" || w.Header().Get("Content-Type") != "application/octet-stream" {
				t.Fatal("headers")
			}
			if method == "GET" && !bytes.Equal(w.Body.Bytes(), first) || method == "HEAD" && w.Body.Len() != 0 {
				t.Fatal("body")
			}
		} else if w.Header().Get("Cloudflare-CDN-Cache-Control") != "" || w.Body.Len() != 0 {
			t.Fatal("cacheable failure")
		}
	}
	check("GET", g.Path, "", 200)
	check("HEAD", g.Path, "", 200)
	check("GET", g.Path, "Range", 404)
	check("GET", g.Path, "Origin", 404)
	check("GET", strings.Replace(g.Path, "hosts", "%68osts", 1), "", 404)
	check("POST", g.Path, "", 405)
	check("GET", "/backup", "", 404)
	files, e := os.ReadDir(a.dir)
	must(t, e)
	if len(files) != 1 {
		t.Fatal("extra publication files")
	}
	must(t, a.save(1, b, "startup"))
	a.round()
	check("GET", g.Path, "", 200)
	_, e = a.db.Exec("drop table records")
	must(t, e)
	b.Records = []Record{}
	if a.save(1, b, "edit") == nil || !bytes.Equal((*a.live.Load())[g.Path], first) {
		t.Fatal("snapshot lost")
	}
}
