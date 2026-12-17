package main

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hp "hostpublisher/internal"
)

func TestHistory(t *testing.T) {
	k := make([]byte, 32)
	p := ed25519.NewKeyFromSeed(k)
	path := "/" + strings.Repeat("a", 32) + "/hosts"
	now := time.Now().UnixMilli()
	plain := []byte("192.0.2.3 example.test\n")
	makeObj := func(ms int64) []byte {
		obj, e := hp.SealAt(plain, path, k, p, ms)
		if e != nil {
			t.Fatal(e)
		}
		return obj
	}
	var first atomic.Value
	obj := makeObj(now)
	first.Store(obj)
	var calls atomic.Int32
	edge := func(alt bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			if alt {
				calls.Add(1)
				w.Write(obj)
			} else {
				w.Write(first.Load().([]byte))
			}
		}))
	}
	a, b := edge(false), edge(true)
	defer a.Close()
	defer b.Close()
	file := t.TempDir() + "/hosts"
	client := func() *Client {
		return &Client{file: file, URL: a.URL + path, Fallback: []string{b.URL}, path: path, key: k, pub: p[32:], Minimum: now, http: hp.HTTP()}
	}
	c := client()
	if _, e := c.sync(); e != nil {
		t.Fatal(e)
	}
	for _, ms := range []int64{now - 1, now, now + 60000} {
		first.Store(makeObj(ms))
		if v, e := client().sync(); v != "fallback" || e != nil {
			t.Fatal("replay")
		}
	}
	first.Store(obj)
	if _, e := c.sync(); e != nil || calls.Load() != 3 {
		t.Fatal("same object")
	}
	os.Remove(c.private("last_published"))
	os.WriteFile(file, []byte("broken"), 0640)
	if client().recoverLocal() != nil || !hp.Same(file, plain) {
		t.Fatal("rebuild")
	}
	local := []byte("# hostpublisher: manual" + "\n192.0.2.4 Example.TEST.\n")
	os.WriteFile(file, local, 0640)
	if v, e := client().sync(); v != "manual" || e != nil || !hp.Same(file, local) {
		t.Fatal("manual")
	}
	os.Remove(file)
	os.Remove(c.private("hosts.hp"))
	first.Store(makeObj(now - 1))
	if v, e := client().sync(); e != nil || v != "fallback" {
		t.Fatal("state only")
	}
}

func TestNoFallbackOnDiskFailure(t *testing.T) {
	k := make([]byte, 32)
	p := ed25519.NewKeyFromSeed(k)
	path := "/" + strings.Repeat("a", 32) + "/hosts"
	obj, _ := hp.Seal([]byte(hp.Empty), path, k, p)
	var calls atomic.Int32
	c := &Client{file: t.TempDir() + "/hosts", path: path, key: k, pub: p[32:], http: hp.HTTP()}
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		os.Mkdir(c.private("last_published"), 0700)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(obj)
	}))
	defer edge.Close()
	c.URL = edge.URL + path
	c.Fallback = []string{edge.URL}
	if _, e := c.sync(); e == nil || calls.Load() != 1 {
		t.Fatal("switched on write error")
	}
	os.Remove(c.private("last_published"))
	if c.recoverLocal() != nil || !hp.Same(c.file, []byte(hp.Empty)) {
		t.Fatal("interrupted sync recovery")
	}
}
