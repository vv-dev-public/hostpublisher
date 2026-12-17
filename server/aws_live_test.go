package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	hp "hostpublisher/internal"
)

// Never include request URLs, object keys, credentials or raw SDK errors in test output.
func awsCode(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) && regexp.MustCompile("^[a-zA-Z0-9]{1,48}$").MatchString(api.ErrorCode()) {
		return api.ErrorCode()
	}
	var status interface{ HTTPStatusCode() int }
	if errors.As(err, &status) {
		return http.StatusText(status.HTTPStatusCode())
	}
	return "transport or configuration error"
}

func TestLiveAWS(t *testing.T) {
	file := os.Getenv("HP_LIVE_AWS_TEST_CONFIG")
	if file == "" {
		t.Skip("explicit dedicated AWS test configuration required")
	}
	var c struct {
		Region, Bucket string
		Access         string `yaml:"access_key"`
		Secret         string `yaml:"secret_key"`
	}
	st, e := os.Lstat(file)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || hp.Config(file, &c) != nil || !regexp.MustCompile("^[a-z]{2}-[a-z]+-[0-9]+$").MatchString(c.Region) || !regexp.MustCompile("^[a-z0-9-]{3,63}$").MatchString(c.Bucket) || c.Access == "" || c.Secret == "" {
		t.Fatal("invalid or insufficiently protected test configuration")
	}
	public := os.Getenv("HP_LIVE_AWS_REQUIRE_PUBLIC") == "1"
	dir := t.TempDir()
	clientBin := filepath.Join(dir, "client.test")
	if public {
		if exec.Command("go", "test", "-c", "-o", clientBin, "../client").Run() != nil {
			t.Fatal("could not build client integration test")
		}
	}
	a, b := fixture(t)
	a.http = hp.HTTP()
	cfg := &a.cfg.S3
	cfg.Enabled = true
	cfg.Backup = true
	cfg.Region = c.Region
	cfg.Bucket = c.Bucket
	cfg.Access = c.Access
	cfg.Secret = c.Secret
	host := "s3." + c.Region + ".amazonaws.com"
	cfg.Endpoint = "https://" + host
	cfg.Public = "https://" + c.Bucket + "." + host
	a.configureCloud()
	clientBase := cfg.Public
	var edge struct{ Base, Zone, Token string }
	if file := os.Getenv("HP_LIVE_S3_CDN_CONFIG"); file != "" {
		st, e := os.Lstat(file)
		if !public || e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || hp.Config(file, &edge) != nil || !hp.URL(edge.Base, false) || !strings.HasPrefix(edge.Base, "https://") || !zoneID.MatchString(edge.Zone) || edge.Token == "" {
			t.Fatal("bad CDN test settings")
		}
		clientBase = edge.Base
		a.entries = []Entry{{edge.Base, edge.Zone}}
		a.s3Origins = map[string]bool{edge.Base: true}
		a.token = edge.Token
		a.api = "https://api.cloudflare.com/client/v4"
		a.cfg.Cloudflare.Enabled = true
		a.cfg.Cloudflare.Entries = append(a.cfg.Cloudflare.Entries, struct {
			Base   string `yaml:"base_url"`
			Zone   string `yaml:"zone_id"`
			Origin string
		}{edge.Base, edge.Zone, "s3"})
		if code := func() int {
			r, e := a.http.Get(edge.Base + "/?list-type=2&max-keys=1")
			if e != nil {
				return 0
			}
			r.Body.Close()
			return r.StatusCode
		}(); code != 403 {
			t.Fatal("CDN listing status", code)
		}
		t.Log("CDN bucket listing denied")
	}
	var prefix string
	must(t, a.db.QueryRow("select prefix from meta").Scan(&prefix))
	list := func() ([]string, error) {
		page, e := a.bucket.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{Bucket: &c.Bucket, Prefix: &prefix})
		if e != nil {
			return nil, e
		}
		if page.IsTruncated != nil && *page.IsTruncated {
			return nil, hp.Invalid
		}
		var out []string
		for _, item := range page.Contents {
			if item.Key == nil || !strings.HasPrefix(*item.Key, prefix) {
				return nil, hp.Invalid
			}
			out = append(out, *item.Key)
		}
		return out, nil
	}
	keys, e := list()
	if e != nil {
		t.Fatal("scoped list:", awsCode(e))
	} else if len(keys) != 0 {
		t.Fatal("nonempty random namespace")
	} else {
		t.Log("signed scoped list OK")
	}
	anon := func(url string) int {
		res, e := a.http.Get(url)
		if e != nil {
			return 0
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if code := anon(cfg.Public + "/?list-type=2&max-keys=1"); code != 403 {
		t.Fatal("unexpected anonymous listing status", code)
	}
	t.Log("anonymous listing denied")
	// Restrict the SDK to the synthetic groups and the fresh backup namespace.
	var mu sync.Mutex
	registered := map[string]bool{}
	created := map[string]bool{}
	hosts := map[string]bool{}
	for _, g := range b.Groups {
		hosts[g.Path[1:]] = true
	}
	var cached []string
	target := b.Groups[0].Path
	base := a.http.Transport
	a.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if edge.Base != "" && r.URL.String() == edge.Base+target {
			res, err := base.RoundTrip(r)
			if err == nil {
				state := res.Header.Get("CF-Cache-Status")
				switch state {
				case "MISS", "HIT", "DYNAMIC", "BYPASS", "EXPIRED":
				default:
					state = "other"
				}
				t.Log("CDN target GET", res.StatusCode, state, "S3 header", res.Header.Get("x-amz-request-id") != "")
				if res.StatusCode == 200 {
					cached = append(cached, state)
				}
			}
			return res, err
		}
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			key := strings.TrimPrefix(r.URL.Path, "/"+c.Bucket+"/")
			if r.URL.Host != host || (!hosts[key] && !strings.HasPrefix(key, prefix)) {
				return nil, hp.Invalid
			}
			mu.Lock()
			if r.Method == http.MethodPut {
				registered[key] = true
			}
			known := registered[key]
			mu.Unlock()
			if !known {
				return nil, hp.Invalid
			}
			res, err := base.RoundTrip(r)
			if err == nil && res.StatusCode >= 200 && res.StatusCode < 300 && r.Method == http.MethodDelete {
				mu.Lock()
				delete(registered, key)
				mu.Unlock()
			}
			return res, err
		}
		return base.RoundTrip(r)
	})
	t.Cleanup(func() {
		var pending []string
		for k := range registered {
			pending = append(pending, k)
		}
		for _, k := range pending {
			if err := a.remove(k); err != nil {
				t.Error("cleanup", awsCode(err))
			}
		}
		if edge.Base != "" {
			var urls []string
			for key := range created {
				if !registered[key] {
					urls = append(urls, edge.Base+"/"+key)
				}
			}
			if len(urls) > 0 {
				if reason, _ := a.purge(edge.Zone, urls); reason != "" {
					t.Error("CDN cleanup", reason)
				} else {
					time.Sleep(time.Second)
					for _, u := range urls {
						if code := anon(u); code != 403 && code != 404 {
							t.Error("CDN cleanup verification", code)
						}
					}
				}
			}
		}
		left, err := list()
		if len(registered) != 0 || err != nil || len(left) != 0 {
			t.Error("cleanup incomplete", len(registered), len(left))
			return
		}
		t.Log("all registered deletes acknowledged, backup prefix empty")
	})
	must(t, a.save(0, b, "edit"))
	for _, g := range b.Groups {
		key := g.Path[1:]
		obj := (*a.live.Load())[g.Path]
		_, e := a.bucket.PutObject(t.Context(), &s3.PutObjectInput{Bucket: &c.Bucket, Key: &key, Body: bytes.NewReader(obj), ContentType: ptrString("application/octet-stream"), IfNoneMatch: ptrString("*")})
		if e != nil {
			// A failed conditional create must not authorize deleting an existing object.
			mu.Lock()
			delete(registered, key)
			mu.Unlock()
			t.Fatal("conditional publish:", awsCode(e))
		}
		created[key] = true
		if !a.matches(&Publication{Path: g.Path, Object: obj}) {
			t.Fatal("signed readback failed")
		}
		data, status, e := hp.Fetch(a.http, cfg.Public+g.Path)
		t.Log("signed readback OK, key length", len(key)-6, "anonymous GET", status)
		if public && status != 200 {
			t.Error("anonymous hosts download blocked")
		}
		if status != 200 && status != 403 {
			t.Fatal("unexpected anonymous response", status)
		}
		if status == 200 && (e != nil || !bytes.Equal(data, obj)) {
			t.Fatal("anonymous bytes mismatch")
		}
	}
	verifyClient := func(address string, refreshConfig bool) {
		t.Helper()
		if !public || t.Failed() {
			return
		}
		g := b.Groups[0]
		if refreshConfig {
			raw, _ := json.Marshal(map[string]string{"Group": g.ID, "Base": clientBase})
			w := httptest.NewRecorder()
			a.clientConfig(w, httptest.NewRequest("POST", "/client-config", bytes.NewReader(raw)))
			if w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte(c.Access)) || bytes.Contains(w.Body.Bytes(), []byte(c.Secret)) {
				t.Fatal("unsafe client configuration")
			}
			must(t, os.WriteFile(filepath.Join(dir, "client.yaml"), w.Body.Bytes(), 0600))
		}
		cmd := exec.CommandContext(t.Context(), clientBin, "-test.run=^TestLiveS3Client$")
		cmd.Env = []string{"HP_LIVE_S3_CLIENT_DIR=" + dir}
		if cmd.Run() != nil {
			t.Fatal("direct client sync failed")
		}
		if !hp.Same(filepath.Join(dir, "private", "hosts.hp"), (*a.live.Load())[g.Path]) || !hp.Same(filepath.Join(dir, "hosts"), []byte(address+" api.hp.test\n2001:db8::1 api.hp.test\n")) {
			t.Fatal("client files differ")
		}
	}
	edgeRead := func(object []byte) {
		t.Helper()
		if edge.Base == "" {
			return
		}
		got, status, e := hp.Fetch(a.http, edge.Base+target)
		if e != nil || !bytes.Equal(got, object) {
			t.Fatal("CDN byte mismatch", status)
		}
	}
	edgeRead((*a.live.Load())[target])
	if edge.Base != "" {
		time.Sleep(time.Second)
	}
	edgeRead((*a.live.Load())[target])
	if edge.Base != "" && !slices.Equal(cached, []string{"MISS", "HIT"}) {
		t.Error("initial cache transition failed")
	}
	verifyClient("192.0.2.1", true)
	reconcile := func() {
		t.Helper()
		if a.roundSource("s3") != 0 {
			st, _ := a.state()
			for _, p := range st.Status {
				for _, v := range p.Tasks {
					if v.Error != "" {
						t.Log("pending", v.Origin, v.Error)
					}
				}
			}
			t.Fatal("S3 reconciliation pending")
		}
		for path, obj := range *a.live.Load() {
			if !a.matches(&Publication{Path: path, Object: obj}) {
				t.Fatal("published bytes mismatch")
			}
		}
	}
	reconcile()
	old := *a.live.Load()
	must(t, a.save(1, b, "pause"))
	b.Records[0].Address = "192.0.2.42"
	must(t, a.save(2, b, "edit"))
	a.roundSource("s3")
	for path, obj := range old {
		if !a.matches(&Publication{Path: path, Object: obj}) {
			t.Fatal("remote changed during pause")
		}
	}
	edgeRead(old[target])
	cached = nil
	must(t, a.save(3, b, "resume"))
	reconcile()
	for _, g := range b.Groups {
		if bytes.Equal(old[g.Path], (*a.live.Load())[g.Path]) != (g.ID == baseID) {
			t.Fatal("wrong overwrite scope")
		}
	}
	edgeRead((*a.live.Load())[target])
	if edge.Base != "" && !slices.Equal(cached, []string{"MISS", "HIT"}) {
		t.Error("expected MISS then HIT after update")
	}
	verifyClient("192.0.2.42", false)
	t.Log("pause, resume and three same-key overwrites OK")
	old = *a.live.Load()
	must(t, a.save(4, b, "rotate:"+b.Groups[0].ID))
	reconcile()
	for _, g := range b.Groups {
		if bytes.Equal(old[g.Path], (*a.live.Load())[g.Path]) == (g.ID == b.Groups[0].ID) {
			t.Fatal("wrong rotation scope")
		}
	}
	must(t, a.save(5, b, "force"))
	reconcile()
	verifyClient("192.0.2.42", true)
	if public && !t.Failed() {
		t.Log("credential-free client verified initial, updated and rotated objects")
	}
	t.Log("single-group rotation and resync OK")
	a.cfg.Backup.Password = random()
	a.upload = make(chan string, 1)
	var uploaded []string
	for range 6 {
		must(t, a.backupDB(a.db, false))
		name := <-a.upload
		if e := a.uploadBackup(name); e != nil {
			t.Fatal("backup upload or privacy check", awsCode(e))
		}
		uploaded = append(uploaded, prefix+name)
		if edge.Base != "" {
			if code := anon(edge.Base + "/" + prefix + name); code != 403 {
				t.Fatal("unexpected CDN backup status", code)
			}
		}
		if code := anon(cfg.Public + "/" + prefix + name); code != 403 {
			t.Fatal("unexpected anonymous backup status", code)
		}
	}
	keys, e = list()
	if e != nil {
		t.Fatal("verification list", awsCode(e))
	}
	local, e := os.ReadDir(filepath.Join(a.dir, "backups"))
	must(t, e)
	if len(local) != 5 || len(keys) != 5 || !slices.Equal(keys, slices.Delete(slices.Clone(uploaded), 1, 2)) {
		t.Fatal("unexpected rotation", len(local), len(keys))
	}
	for i, f := range local {
		if prefix+f.Name() != keys[i] {
			t.Fatal("local and remote sets differ")
		}
	}
	t.Log("six encrypted uploads, probes removed, anonymous reads denied, five retained with second oldest pruned")
	must(t, a.save(5, Backup{2, b.Groups[2:], []Record{}}, "edit"))
	reconcile()
	for _, g := range b.Groups[:2] {
		if registered[g.Path[1:]] {
			t.Fatal("group deletion not acknowledged")
		}
	}
	for _, g := range b.Groups[:2] {
		if code := anon(cfg.Public + g.Path); code != 403 && code != 404 {
			t.Error("unexpected anonymous status after deletion", code)
		}
	}
	t.Log("group removal OK")
}

func ptrString(v string) *string { return &v }
