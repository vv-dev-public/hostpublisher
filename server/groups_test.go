package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	hp "hostpublisher/internal"
)

func TestSystemGroups(t *testing.T) {
	_, b := fixture(t)
	west, east, base, all := b.Groups[0], b.Groups[1], b.Groups[2], b.Groups[3]
	if len(base.Path) != 39 || len(all.Path) != 71 || base.Path == west.Path {
		t.Fatal("path lengths")
	}
	newGroup := group("Future")
	b.Records = append(b.Records, Record{"backup.hp.test", "A", "192.0.2.8", "", true, []string{baseID}})
	b.Groups = append(b.Groups, newGroup)
	m, e := b.render()
	must(t, e)
	const common = "192.0.2.8 backup.hp.test\n"
	const v4 = "192.0.2.1 api.hp.test\n"
	const v6 = "2001:db8::1 api.hp.test\n"
	for g, want := range map[Group]string{west: v4 + v6 + common, east: v4 + common, base: common, all: v4 + v6 + common, newGroup: common} {
		if string(m[g.Path]) != want {
			t.Fatalf("unexpected output for %s", g.Name)
		}
	}
	b.Records[2].Enabled = false
	m, e = b.render()
	must(t, e)
	if string(m[base.Path]) != hp.Empty || string(m[newGroup.Path]) != hp.Empty || string(m[all.Path]) != v4+v6 {
		t.Fatal("disabled")
	}
	for _, id := range []string{allID, baseID} {
		for _, action := range []string{"remove", "rename"} {
			if b.apply(Change{ID: id, Name: "new", Action: action}) == nil {
				t.Fatal("mutable system group")
			}
		}
	}
	for _, ids := range [][]string{{allID}, {baseID, west.ID}, {east.ID, allID}} {
		b.Records[2].Groups = ids
		if _, e = b.render(); e == nil {
			t.Fatal("invalid membership")
		}
	}
	b.Records[2].Groups = []string{baseID}
	for _, name := range []string{" ALL ", "base", "All"} {
		b.Groups[0].Name = name
		if _, e = b.render(); e == nil {
			t.Fatal("reserved name")
		}
	}
	b.Groups[0] = west
	b.Groups[3].Path = group("short").Path
	if _, e = b.render(); e == nil {
		t.Fatal("short ALL")
	}
	b.Groups[3] = all
	b.Groups[3].Path = "/" + west.Path[1:33] + random() + "/hosts"
	if west.Path == b.Groups[3].Path {
		t.Fatal("path truncated")
	}
}

func TestGroupPublish(t *testing.T) {
	a := mockApp(t.TempDir(), "")
	must(t, a.open(true))
	defer a.db.Close()
	s, e := a.state()
	must(t, e)
	west, east := group("W"), group("E")
	b := s.Backup
	b.Groups = append(b.Groups, west, east)
	b.Records = []Record{{"api.hp.test", "A", "192.0.2.10", "", true, []string{west.ID}}}
	var rev int64
	publish := func() map[string][]byte {
		t.Helper()
		must(t, a.save(rev, b, "edit"))
		rev++
		if a.round() != 0 {
			t.Fatal("pending")
		}
		objects := map[string][]byte{}
		for _, g := range b.Groups {
			v, code, e := hp.Fetch(a.http, "https://edge.hp.test"+g.Path)
			must(t, e)
			if code != 200 {
				t.Fatal(code)
			}
			objects[g.Name] = v
		}
		return objects
	}
	before := publish()
	b.Records[0].Groups = []string{east.ID}
	after := publish()
	for name, old := range before {
		if bytes.Equal(old, after[name]) != system(name) {
			t.Fatal("move", name)
		}
	}
	must(t, b.importHosts("192.0.2.10 api.hp.test", []string{baseID}))
	must(t, b.importHosts("192.0.2.10 api.hp.test", []string{west.ID}))
	if len(b.Records) != 3 {
		t.Fatal("per group import")
	}
	b.Records = b.Records[1:2]
	promoted := publish()
	for name, old := range after {
		if bytes.Equal(old, promoted[name]) != (name == "E" || name == allID) {
			t.Fatal("promote", name)
		}
	}
	b.Records[0].Address = "192.0.2.11"
	changed := publish()
	for name, v := range changed {
		if bytes.Equal(v, promoted[name]) {
			t.Fatal("BASE update", name)
		}
	}
}

func TestAggregateLimit(t *testing.T) {
	_, b := fixture(t)
	for i := 0; i < 17000; i++ {
		n := fmt.Sprintf("%05d%s.test", i, strings.Repeat("a", 48))
		b.Records = append(b.Records, Record{n, "A", "192.0.2.1", "", true, []string{b.Groups[i%2].ID}})
	}
	if _, e := b.render(); e == nil || !strings.Contains(e.Error(), "ALL exceeds") {
		t.Fatal("aggregate limit")
	}
}
