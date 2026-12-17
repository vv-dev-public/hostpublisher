package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	hp "hostpublisher/internal"
)

func (a *App) download(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	path := r.URL.Path
	if r.Method != "GET" && r.Method != "HEAD" {
		w.WriteHeader(405)
		return
	}
	if !hp.Path.MatchString(path) || r.RequestURI != path || r.Header.Get("Origin") != "" || r.Header.Get("Range") != "" {
		w.WriteHeader(404)
		return
	}
	live := a.live.Load()
	if live == nil {
		w.WriteHeader(503)
		return
	}
	b := (*live)[path]
	if b == nil {
		w.WriteHeader(404)
		return
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	h.Set("Cloudflare-CDN-Cache-Control", "public, max-age=86400")
	if r.Method == "GET" {
		w.Write(b)
	}
}

// S3 masks absent objects as AccessDenied for anonymous readers without
// ListBucket. Only accept that response after a successful delete and purge.
func (a *App) checkRevoked(t *Task, p *Publication) string {
	res, err := a.http.Get(t.Base + p.Path)
	if err != nil {
		return "network"
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return ""
	}
	if res.StatusCode == http.StatusForbidden && t.Origin == "s3" && t.Purged > 0 && t.LastPurge == digest(nil) && res.Header.Get("X-Amz-Request-Id") != "" {
		for _, origin := range p.Tasks {
			if origin.Origin == "s3" && origin.Zone == "" && origin.Phase == "done" && origin.LastVerified == digest(nil) {
				var reply struct {
					XMLName xml.Name `xml:"Error"`
					Code    string
				}
				data, e := io.ReadAll(io.LimitReader(res.Body, 8193))
				if e == nil && len(data) <= 8192 && xml.Unmarshal(data, &reply) == nil && reply.Code == "AccessDenied" {
					return ""
				}
			}
		}
	}
	if res.StatusCode == 200 {
		return "stale"
	}
	return "http " + strconv.Itoa(res.StatusCode)
}

func (a *App) check(t *Task, p *Publication) string {
	base := t.Base
	if base == "" {
		return ""
	}
	if p.Object == nil {
		return a.checkRevoked(t, p)
	}
	b, status, e := hp.Fetch(a.http, base+p.Path)
	if e != nil {
		if status == 0 {
			return "network"
		}
		return "http " + strconv.Itoa(status)
	}
	if digest(b) != digest(p.Object) {
		return "stale"
	}
	return ""
}

func (a *App) purge(zone string, urls []string) (string, int64) {
	if zone == "" {
		return "", 0
	}
	b, _ := json.Marshal(map[string][]string{"files": urls})
	req, e := http.NewRequest("POST", a.api+"/zones/"+zone+"/purge_cache", bytes.NewReader(b))
	if e != nil {
		return "configuration", 0
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	res, e := a.http.Do(req)
	if e != nil {
		return "api network", 0
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		v := res.Header.Get("Retry-After")
		n, _ := strconv.ParseInt(v, 10, 32)
		if d, err := http.ParseTime(v); err == nil {
			n = d.Unix() - time.Now().Unix()
		}
		return "rate limited", n
	}
	if res.StatusCode != 200 {
		return "api " + strconv.Itoa(res.StatusCode), 0
	}
	var result struct{ Success bool }
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &result) != nil || !result.Success {
		return "api rejected", 0
	}
	return "", 0
}

func (t *Task) fail(reason string, delay int64) {
	backoff := []int64{3, 5, 10, 20, 30}
	now := time.Now().Unix()
	t.Error = reason
	t.Next = now + max(delay, backoff[min(t.Attempts, 4)])
	t.Attempts++
}

func (a *App) persist(p *Publication) bool {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if !a.current(p) {
		return false
	}
	// Independent source workers update only their own entries.
	for _, t := range p.Tasks {
		for i, old := range a.results[p.Path] {
			if t.Entry == old.Entry && t.Origin == old.Origin {
				a.results[p.Path][i] = t
			}
		}
	}
	return true
}

type job struct {
	p *Publication
	t *Task
}

func (a *App) round() time.Duration { return a.roundSource("") }

func (a *App) roundSource(source string) time.Duration {
	s, e := a.state()
	if e != nil {
		log.Print("ERROR publication snapshot failed")
		return 5 * time.Second
	}
	if s.Paused || s.Restored {
		return 0
	}
	now := time.Now().Unix()
	zones := map[string][]job{}
	var verify []job
	for i := range s.Status {
		p := &s.Status[i]
		if source != "" {
			p.Tasks = slices.DeleteFunc(p.Tasks, func(t Task) bool { return t.Origin != source })
		}
		if allDone(*p) {
			continue
		}
		staged := false
		ready := true
		for k := range p.Tasks {
			t := &p.Tasks[k]
			if t.Zone != "" || t.Phase == "done" {
				continue
			}
			ready = false
			if t.Next > now {
				continue
			}
			if !a.current(p) {
				return time.Second
			}
			staged = true
			if reason := a.syncSource(p); reason != "" {
				t.fail(reason, 0)
			} else {
				if !a.current(p) {
					return time.Second
				}
				ready = true
				t.Phase = "done"
				t.Error = ""
				t.Verified = now
				t.LastVerified = digest(p.Object)
			}
		}
		for k := range p.Tasks {
			t := &p.Tasks[k]
			if t.Zone == "" || t.Next > now || t.Origin == "s3" && !ready {
				continue
			}
			if t.Phase == "inspect" {
				staged = true
				if a.check(t, p) == "" {
					t.Phase = "done"
					t.Verified = now
					t.LastVerified = digest(p.Object)
					continue
				}
				t.Phase = "origin"
			}
			if t.Phase == "origin" {
				staged = true
				t.Phase = "purge"
				t.Error = ""
			}
		}
		if staged && !a.persist(p) {
			return time.Second
		}
		for k := range p.Tasks {
			t := &p.Tasks[k]
			if t.Next > now || t.Origin == "s3" && !ready {
				continue
			}
			switch t.Phase {
			case "purge":
				zones[t.Zone] = append(zones[t.Zone], job{p, t})
			case "verify":
				verify = append(verify, job{p, t})
			}
		}
	}
	for zone, list := range zones {
		for len(list) > 0 {
			n := min(len(list), 30)
			batch := list[:n]
			list = list[n:]
			urls := []string{}
			for _, j := range batch {
				if !a.current(j.p) {
					return time.Second
				}
				urls = append(urls, j.t.Base+j.p.Path)
			}
			var until int64
			if a.db.QueryRow("select coalesce(max(until_time),0) from cooldown where zone=?", zone).Scan(&until) != nil {
				return time.Second
			}
			reason, delay := "rate limited", until-time.Now().Unix()
			if delay <= 0 {
				reason, delay = a.purge(zone, urls)
				if reason == "rate limited" {
					delay = max(3, delay)
					if _, e := a.db.Exec("insert or replace into cooldown values(?,?)", zone, time.Now().Unix()+delay); e != nil {
						return time.Second
					}
				}
			}
			if reason == "rate limited" {
				batch = append(batch, list...)
				list = nil
			}
			for _, j := range batch {
				if reason != "" {
					j.t.fail(reason, delay)
				} else {
					j.t.Phase = "verify"
					j.t.Purged = time.Now().Unix()
					j.t.LastPurge = digest(j.p.Object)
					j.t.Error = ""
					verify = append(verify, j)
				}
				if !a.persist(j.p) {
					return time.Second
				}
			}
		}
	}
	for _, j := range verify {
		t := j.t
		if !a.current(j.p) {
			return time.Second
		}
		if reason := a.check(t, j.p); reason != "" {
			if reason != "network" {
				t.Phase = "purge"
			}
			t.fail(reason, 0)
		} else {
			t.Phase = "done"
			t.Error = ""
			t.Next = 0
			t.Verified = time.Now().Unix()
			t.LastVerified = digest(j.p.Object)
		}
		if !a.persist(j.p) {
			return time.Second
		}
	}
	wait := int64(86400)
	pending := false
	for _, p := range s.Status {
		for _, t := range p.Tasks {
			if t.Phase != "done" {
				if t.Origin == "s3" && t.Zone != "" && len(p.Tasks) > 0 && p.Tasks[0].Zone == "" && p.Tasks[0].Phase != "done" {
					continue
				}
				pending = true
				wait = min(wait, t.Next-time.Now().Unix())
			}
		}
	}
	if !pending {
		return 0
	}
	return time.Duration(max(wait, 1)) * time.Second
}

func (a *App) worker(source string, wake <-chan struct{}) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	var report hp.Reporter
	var retry <-chan time.Time
	for {
		select {
		case <-wake:
		case <-retry:
		case <-tick.C:
			if source == "s3" {
				continue
			}
			if st, e := a.state(); e == nil && !st.Paused && !st.Restored {
				a.save(st.Revision, st.Backup, "inspect")
			}
		}
		retry = nil
		if wait := a.roundSource(source); wait > 0 {
			report.Result(source + " publication pending")
			retry = time.After(wait)
		} else {
			report.Result("")
		}
	}
}
