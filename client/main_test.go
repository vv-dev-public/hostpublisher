package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hp "hostpublisher/internal"
)

func TestClient(t *testing.T) {
	for _, n := range []int{32, 64} {
		t.Run(strings.Repeat("x", n), func(t *testing.T) { testSubscription(t, n) })
	}
}

func testSubscription(t *testing.T, n int) {
	dir := t.TempDir()
	file := dir + "/cfg"
	key := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(key)
	pub := priv.Public().(ed25519.PublicKey)
	enc := base64.StdEncoding.EncodeToString
	p := "/" + strings.Repeat("1", n) + "/hosts"
	var bad, backup atomic.Bool
	var calls atomic.Int32
	data := []byte("# test\n192.0.2.1 api.hp.test\n# last\n")
	obj, _ := hp.Seal(data, p, key, priv)
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != p {
			t.Error("path")
		}
		if !backup.Load() && bad.Load() {
			w.WriteHeader(403)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(obj)
	}))
	defer edge.Close()
	config := "version: 1.1.9\nbase_url: " + edge.URL + "\nmin_published: 1700000000000\ndownload_path: " + p + "\npsk: " + enc(key) + "\nsigning_public_key: " + enc(pub) + "\ninterval_seconds: "
	var c Client
	for _, v := range []string{"0", "86401", "1.0", "1.5", "2", "'1'", "1\nfoo: 1", "86400", "3"} {
		c = Client{}
		os.WriteFile(file, []byte(config+v), 0600)
		if (c.load(file) == nil) != (v == "86400" || v == "3") {
			t.Fatal(v)
		}
	}
	c.file = dir + "/hosts"
	c.http = edge.Client()
	bad.Store(true)
	if _, e := c.sync(); e == nil {
		t.Fatal("403")
	}
	if _, e := os.Stat(c.file); !os.IsNotExist(e) {
		t.Fatal("created")
	}
	bad.Store(false)
	if _, e := c.sync(); e != nil {
		t.Fatal(e)
	}
	st, _ := os.Stat(c.file)
	time.Sleep(time.Millisecond)
	c.sync()
	other, _ := os.Stat(c.file)
	if !hp.Same(c.file, data) || !st.ModTime().Equal(other.ModTime()) || st.Mode().Perm() != 0640 {
		t.Fatal("rewrite")
	}
	c.Fallback = []string{edge.URL}
	backup.Store(true)
	c.URL = "https://127.0.0.1:1" + p
	if status, e := c.sync(); e != nil || status != "fallback" || calls.Load() != 3 {
		t.Fatal("fallback")
	}
	c.key = priv[32:]
	if _, e := c.sync(); e == nil || !hp.Same(c.file, data) || calls.Load() != 4 {
		t.Fatal("preserve")
	}
}

func TestRejectBeforeWrite(t *testing.T) {
	k := make([]byte, 32)
	p := ed25519.NewKeyFromSeed(k)
	path := "/" + strings.Repeat("a", 32) + "/hosts"
	obj, _ := hp.Seal([]byte(hp.Empty), path, k, p)
	other, _ := hp.Seal([]byte(hp.Empty), strings.Replace(path, "a", "b", 1), k, p)
	tests := [][]byte{other, obj[:len(obj)-1], []byte(hp.Empty), make([]byte, hp.Limit+1), nil}
	for _, v := range tests {
		t.Run("invalid", func(t *testing.T) {
			var requests atomic.Int32
			edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if v == nil {
					http.Redirect(w, r, "/next", 302)
					return
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(v)
			}))
			defer edge.Close()
			h := hp.HTTP()
			h.Transport = edge.Client().Transport
			c := Client{URL: edge.URL + path, path: path, key: k, pub: p[32:], file: t.TempDir() + "/hosts", http: h}
			old := []byte("192.0.2.9 api.hp.test\n")
			os.WriteFile(c.file, old, 0640)
			if _, e := c.sync(); e == nil || !hp.Same(c.file, old) || requests.Load() != 1 {
				t.Fatal("invalid response accepted or retried")
			}
		})
	}
}

func TestConfigVersionAndReader(t *testing.T) {
	file := t.TempDir() + "/client.yaml"
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	settings := "base_url: https://dl.hp.test\nmin_published: 1700000000000\ndownload_path: /" + strings.Repeat("a", 32) + "/hosts\npsk: " + key + "\nsigning_public_key: " + key + "\ninterval_seconds: 5\n"
	for _, ver := range []string{"", "version: 2.1.0\n", "version: 1.2.0\n", "version: 1.1\n"} {
		if err := os.WriteFile(file, []byte(ver+settings), 0600); err != nil {
			t.Fatal(err)
		}
		if err := new(Client).load(file); err != hp.ErrVersion {
			t.Fatal("unexpected version check", err)
		}
	}
	for _, tc := range []struct {
		line  string
		valid bool
	}{
		{"", true}, {"reader_uid: 1000", false},
		{"dns: {adaptive_ttl: true}", true},
		{"dns: {local_ttl: 5, adaptive_ttl: true, max_adaptive_ttl: 4}", false},
		{"dns: {local_ttl: 125, adaptive_ttl: false}", true},
		{"dns: {max_adaptive_ttl: -1}", false},
		{"dns: {max_ttl: 120}", false},
	} {
		line := tc.line
		if err := os.WriteFile(file, []byte("version: \"1.1.1\"\n"+settings+line), 0600); err != nil {
			t.Fatal(err)
		}
		c := new(Client)
		if (c.load(file) == nil) != tc.valid {
			t.Fatal("unexpected configuration result", line)
		}
		if tc.valid && (c.DNS.MaxAdaptiveTTL != 120 || c.DNS.Adaptive != strings.Contains(line, "true")) {
			t.Fatal("adaptive defaults", line)
		}
	}
}

func TestExample(t *testing.T) {
	const file = "../client.example.yaml"
	if _, e := os.Stat(file); os.IsNotExist(e) {
		t.Skip("local example unavailable")
	}
	if e := new(Client).load(file); e != nil {
		t.Fatal(e)
	}
}
