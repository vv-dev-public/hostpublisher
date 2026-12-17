package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	hp "hostpublisher/internal"
)

func fixture(t *testing.T) (*App, Backup) {
	t.Helper()
	a := &App{dir: t.TempDir()}

	if e := a.open(true); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.db.Close() })
	x, y := group("West"), group("East")
	return a, Backup{2, append([]Group{x, y}, systemGroups()...), []Record{{"API.HP.TEST.", "A", "192.0.2.1", "", true, []string{x.ID, y.ID}}, {"api.hp.test", "AAAA", "2001:db8::1", "", true, []string{x.ID}}}}
}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestModel(t *testing.T) {
	_, b := fixture(t)
	m, e := b.render()
	must(t, e)
	if string(m[b.Groups[0].Path]) != "192.0.2.1 api.hp.test\n2001:db8::1 api.hp.test\n" {
		t.Fatal("order")
	}
	b.Records[0].Enabled = false
	b.Records[0].Comment = strings.Repeat("测", 1024)
	b.Groups[0].Name = strings.Repeat("测", 64)
	m, e = b.render()
	must(t, e)
	if string(m[b.Groups[1].Path]) != hp.Empty {
		t.Fatal("empty")
	}
	b.Groups[0].Name += "x"
	if _, e = b.render(); e == nil {
		t.Fatal("length")
	}
	b.Groups[0].Name = "ok"
	b.Records[0].Comment += "x"
	if _, e = b.render(); e == nil {
		t.Fatal("comment")
	}
	b.Records[0].Comment = ""
	b.Records = append(b.Records, b.Records[0])
	if _, e = b.render(); e == nil {
		t.Fatal("duplicate")
	}
}

func TestRecover(t *testing.T) {
	a, b := fixture(t)
	var mu sync.Mutex
	counts := map[string]int{}
	fail := true
	stale := false
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "POST" {
			counts[r.URL.Path]++
			var v map[string][]string
			if json.NewDecoder(r.Body).Decode(&v) != nil || len(v) != 1 || len(v["files"]) == 0 || r.Header.Get("Authorization") != "Bearer mock" {
				t.Error("request")
			}
			if fail && strings.Contains(r.URL.Path, "/b/") {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(429)
				return
			}
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		if stale {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("old"))
			return
		}
		a.download(w, r)
	}))
	defer edge.Close()
	a.http = edge.Client()
	a.token = "mock"
	a.api = edge.URL
	a.entries = []Entry{{edge.URL, "a"}, {edge.URL, "b"}}
	restart := func() {
		must(t, a.db.Close())
		must(t, a.open(false))
		s, e := a.state()
		must(t, e)
		must(t, a.save(s.Revision, s.Backup, "startup"))
	}
	must(t, a.save(0, b, "edit"))
	restart()
	must(t, a.save(1, b, "force"))
	if a.round() == 0 {
		t.Fatal("rate")
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	must(t, a.save(1, b, "retry"))
	a.round()
	if counts["/zones/b/purge_cache"] != 1 {
		t.Fatal("Retry-After bypass")
	}
	_, e := a.db.Exec("update cooldown set until_time=0")
	must(t, e)
	must(t, a.save(1, b, "retry"))
	a.round()
	a.round()
	if counts["/zones/a/purge_cache"] != 1 || counts["/zones/b/purge_cache"] != 2 {
		t.Fatal(counts)
	}
	b.Records[0].Comment = "note"
	must(t, a.save(1, b, "edit"))
	a.round()
	if counts["/zones/a/purge_cache"] != 1 {
		t.Fatal("comment")
	}
	if a.save(1, b, "edit") != conflict {
		t.Fatal("revision")
	}
	path := b.Groups[0].Path
	first, _, e := hp.Fetch(a.http, edge.URL+path)
	must(t, e)
	for _, suffix := range []string{"/", "/api/state", path + "?", path + "?v=1"} {
		if _, status, _ := hp.Fetch(a.http, edge.URL+suffix); status != 404 {
			t.Fatal("route")
		}
	}
	mu.Lock()
	stale = true
	mu.Unlock()
	b.Records[0].Address = "192.0.2.2"
	must(t, a.save(2, b, "edit"))
	if a.round() == 0 {
		t.Fatal("stale")
	}
	s, _ := a.state()
	mu.Lock()
	stale = false
	mu.Unlock()
	b.Records[0].Address = "192.0.2.1"
	must(t, a.save(3, b, "edit"))
	for _, st := range s.Status {
		if st.Path == b.Groups[2].Path {
			continue
		} // BASE remained empty.
		if a.persist(&st) {
			t.Fatal("late")
		}
	}
	restart()
	a.round()
	last, _, e := hp.Fetch(a.http, edge.URL+path)
	must(t, e)
	if bytes.Equal(first, last) {
		t.Fatal("ABA")
	}
	must(t, a.save(4, b, "force"))
	a.round()
	if counts["/zones/a/purge_cache"] != 3 {
		t.Fatal("force")
	}
	restart()
	if !bytes.Equal((*a.live.Load())[path], last) {
		t.Fatal("restart changed object")
	}
	must(t, a.save(4, b, "rotate:"+b.Groups[0].ID))
	restart()
	a.round()
	if bytes.Equal((*a.live.Load())[path], last) {
		t.Fatal("rekey")
	}
	must(t, a.save(5, Backup{2, b.Groups[2:], []Record{}}, "edit"))
	a.round()
	if _, status, _ := hp.Fetch(a.http, edge.URL+path); status != 404 {
		t.Fatal("revoke")
	}
}

func testKey(t *testing.T, a *App, id string) []byte {
	t.Helper()
	var k []byte
	must(t, a.db.QueryRow("select psk from keys join groups using(path) where id=? or path=?", id, id).Scan(&k))
	return k
}

func TestPublicationTime(t *testing.T) {
	const now = 1797379200123
	for _, v := range []int64{now, now + 100} {
		n, e := nextTime(v, now)
		must(t, e)
		if n != v+1 {
			t.Fatal(n)
		}
	}
	if _, e := nextTime(now+30000, now); e == nil {
		t.Fatal("rollback")
	}
}
