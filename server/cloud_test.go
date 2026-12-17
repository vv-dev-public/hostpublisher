package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloudOrder(t *testing.T) {
	a, b := fixture(t)
	var mu sync.Mutex
	objects := map[string][]byte{}
	fail, leak := true, true
	puts, local, remote := 0, 0, 0
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := r.URL.Path
		if path == "/bucket" {
			path += "/"
		}
		if r.Method == "POST" {
			if strings.Contains(path, "/local/") {
				local++
			} else {
				remote++
			}
			fmt.Fprint(w, `{"success":true}`)
			return
		}
		if strings.HasPrefix(path, "/bucket/") {
			if strings.HasPrefix(path, "/bucket/db-backup-") && r.Header.Get("Authorization") == "" {
				w.WriteHeader(403)
				return
			}
			if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
				t.Error("unsigned")
			}
			key := strings.TrimPrefix(path, "/bucket/")
			switch r.Method {
			case "PUT":
				if fail {
					w.WriteHeader(500)
					return
				}
				puts++
				objects[key], _ = io.ReadAll(r.Body)
			case "GET":
				if key == "" {
					prefix := r.URL.Query().Get("prefix")
					if !strings.HasPrefix(prefix, "db-backup-") || !strings.HasSuffix(prefix, "/") {
						t.Error("unrestricted list")
					}
					fmt.Fprint(w, "<ListBucketResult>")
					for k := range objects {
						if strings.HasPrefix(k, prefix) {
							fmt.Fprintf(w, "<Contents><Key>%s</Key></Contents>", k)
						}
					}
					fmt.Fprint(w, "</ListBucketResult>")
					return
				}
				if v, ok := objects[key]; ok {
					w.Write(v)
				} else {
					w.WriteHeader(404)
				}
			case "DELETE":
				delete(objects, key)
				w.WriteHeader(204)
			}
			return
		}
		if strings.HasPrefix(path, "/db-backup-") {
			if !leak {
				w.WriteHeader(403)
			}
			return
		}
		a.download(w, r)
	}))
	defer edge.Close()
	a.http = edge.Client()
	a.api = edge.URL
	a.entries = []Entry{{edge.URL, "local"}, {edge.URL + "/remote", "remote"}}
	a.s3Origins = map[string]bool{edge.URL + "/remote": true}
	c := &a.cfg.S3
	c.Enabled = true
	c.Region = "us-east-1"
	c.Access = "mock"
	c.Secret = "mock"
	c.Endpoint = edge.URL
	c.Public = edge.URL
	c.Bucket = "bucket"
	a.configureCloud()
	must(t, a.save(0, b, "edit"))
	a.round()
	mu.Lock()
	if local == 0 || remote != 0 {
		t.Fatal("premature purge")
	}
	fail = false
	mu.Unlock()
	must(t, a.save(1, b, "retry"))
	a.round()
	mu.Lock()
	if puts != 4 || remote == 0 {
		t.Fatal(puts, remote)
	}
	mu.Unlock()
	must(t, a.save(1, b, "retry"))
	a.round()
	mu.Lock()
	if puts != 4 {
		t.Fatal("reupload")
	}
	mu.Unlock()
	must(t, a.save(1, b, "pause"))
	if a.round() != 0 {
		t.Fatal("pause")
	}
	must(t, a.save(2, b, "resume"))
	name := fmt.Sprintf("db-backup-%d-%s.db.gz.enc", time.Now().UnixMilli(), random())
	must(t, os.Mkdir(a.dir+"/backups", 0700))
	must(t, os.WriteFile(a.dir+"/backups/"+name, []byte("encrypted fixture"), 0600))
	if a.uploadBackup(name) == nil {
		t.Fatal("public backup")
	}
	mu.Lock()
	leak = false
	var prefix string
	must(t, a.db.QueryRow("select prefix from meta").Scan(&prefix))
	for i := range 8 {
		objects[prefix+fmt.Sprintf("db-backup-%d-%032x.db.gz.enc", time.Now().UnixMilli()-1000+int64(i), i)] = []byte("old")
	}
	objects[prefix+"unrelated"] = []byte("keep")
	mu.Unlock()
	must(t, a.uploadBackup(name))
	must(t, a.save(3, Backup{2, b.Groups[2:], []Record{}}, "edit"))
	a.round()
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for k := range objects {
		if strings.HasPrefix(k, prefix) && backupName.MatchString(strings.TrimPrefix(k, prefix)) {
			n++
		}
	}
	if n != 5 || objects[prefix+"unrelated"] == nil || objects[prefix+name] == nil {
		t.Fatal("remote rotation")
	}
	if _, ok := objects[b.Groups[0].Path[1:]]; ok {
		t.Fatal("not deleted")
	}
}

func TestDelayedUploadAndDelete(t *testing.T) {
	a, b := fixture(t)
	blocked, release := make(chan struct{}), make(chan struct{})
	key := b.Groups[0].Path
	var once sync.Once
	var deleted atomic.Bool
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bucket"+key {
			switch r.Method {
			case "PUT":
				once.Do(func() { close(blocked); <-release })
				if deleted.Load() {
					t.Error("recreated revoked object")
				}
			case "DELETE":
				deleted.Store(true)
			case "GET":
				w.WriteHeader(404)
			}
		} else if r.Method == "POST" {
			fmt.Fprint(w, `{"success":true}`)
		} else if strings.HasPrefix(r.URL.Path, "/bucket/") {
			w.WriteHeader(404)
		} else {
			a.download(w, r)
		}
	}))
	defer edge.Close()
	a.http = edge.Client()
	a.api = edge.URL
	a.entries = []Entry{{edge.URL, "local"}}
	c := &a.cfg.S3
	c.Enabled = true
	c.Access = "mock"
	c.Secret = "mock"
	c.Region = "us-east-1"
	c.Endpoint = edge.URL
	c.Public = edge.URL + "/other"
	c.Bucket = "bucket"
	a.configureCloud()
	must(t, a.save(0, b, "edit"))
	done := make(chan struct{})
	go func() { a.roundSource("s3"); close(done) }()
	select {
	case <-blocked:
	case <-time.After(4 * time.Second):
		close(release)
		t.Fatal("upload did not start")
	}
	if a.roundSource("local") != 0 {
		close(release)
		t.Fatal("local blocked")
	}
	must(t, a.save(1, Backup{2, b.Groups[2:], []Record{}}, "edit"))
	close(release)
	<-done
	a.roundSource("s3")
	if !deleted.Load() || (*a.live.Load())[key] != nil {
		t.Fatal("delete not applied")
	}
}

func TestRevocationStatus(t *testing.T) {
	const denied = "<Error><Code>AccessDenied</Code></Error>"
	for _, tt := range []struct {
		name, origin              string
		deleted, purged, s3Header bool
		body                      string
		active, ok                bool
	}{
		{"masked missing object", "s3", true, true, true, denied, false, true},
		{"local error", "local", true, true, true, denied, false, false},
		{"delete failed", "s3", false, true, true, denied, false, false},
		{"not purged", "s3", true, false, true, denied, false, false},
		{"edge blocked", "s3", true, true, false, denied, false, false},
		{"unrelated error", "s3", true, true, true, "<Error><Code>InvalidAccessKeyId</Code></Error>", false, false},
		{"live object", "s3", true, true, true, denied, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.s3Header {
					w.Header().Set("X-Amz-Request-Id", "test")
				}
				w.WriteHeader(403)
				io.WriteString(w, tt.body)
			}))
			defer edge.Close()
			src := Task{Origin: "s3"}
			if tt.deleted {
				src.Phase = "done"
				src.LastVerified = digest(nil)
			}
			cdn := Task{Entry: Entry{Base: edge.URL, Zone: "zone"}, Origin: tt.origin}
			if tt.purged {
				cdn.Purged = 1
				cdn.LastPurge = digest(nil)
			}
			p := Publication{Path: "/test", Tasks: []Task{src, cdn}}
			if tt.active {
				p.Object = []byte("active")
			}
			a := App{http: edge.Client()}
			if (a.check(&cdn, &p) == "") != tt.ok {
				t.Fatal("unexpected verification result")
			}
		})
	}
}
