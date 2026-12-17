package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	hp "hostpublisher/internal"
)

//go:embed index.html app.js style.css
var assets embed.FS

func (a *App) admin(origin string) http.Handler { return a.adminWithTTL(origin, 8*time.Hour) }

func (a *App) handler(origin string, auth *Auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		scheme := "http"
		if secure(r) {
			scheme = "https"
		}
		expected := scheme + "://" + r.Host
		if origin != "" && expected != origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != expected {
			w.WriteHeader(403)
			return
		}
		path := r.URL.Path
		if r.Method == "GET" && (path == "/" || path == "/app.js" || path == "/style.css") {
			if path == "/" {
				path = "/index.html"
			}
			b, _ := assets.ReadFile(path[1:])
			http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(b))
			return
		}
		if path == "/setup" && r.Method == "GET" {
			auth.status(w)
			return
		}
		if r.Method == "POST" {
			if r.Header.Get("Origin") != expected {
				w.WriteHeader(403)
				return
			}
			if path == "/restore" {
				auth.uploadRestore(a, w, r)
				return
			}
			if path == "/login" || path == "/setup" {
				auth.account(a, w, r)
				return
			}
		} else if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		c, e := r.Cookie(cookieName(r))
		if e != nil {
			w.WriteHeader(401)
			return
		}
		auth.Lock()
		s, ok := auth.sessions[c.Value]
		now := time.Now()
		if !ok || !now.Before(s.deadline()) {
			delete(auth.sessions, c.Value)
			auth.Unlock()
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" && r.Header.Get("X-CSRF") != s.csrf {
			auth.Unlock()
			w.WriteHeader(403)
			return
		}
		// Only explicit UI activity renews idle time. Status polls never do.
		if r.Method == "POST" && path == "/activity" {
			s.idleUntil = now.Add(sessionIdle)
			auth.sessions[c.Value] = s
		}
		username := auth.user
		auth.Unlock()
		h.Set("X-Session-Remaining-Ms", fmt.Sprint(s.deadline().Sub(now).Milliseconds()))
		h.Set("Content-Type", "application/json")
		if r.Method == "GET" {
			st, e := a.state()
			if e != nil {
				w.WriteHeader(500)
				return
			}
			switch path {
			case "/state":
				bases := a.bases()
				h.Set("X-CSRF", s.csrf)
				json.NewEncoder(w).Encode(struct {
					State
					VerificationKey VerificationKey
					ClientEntries   []string
					RemoteBackup    string
					LastBackup      int64
					Username        string
				}{st, verificationKey(a.sign), bases, a.backupStatus(), a.lastBackup.Load(), username})
			case "/hosts":
				data, err := st.Backup.render()
				if err != nil {
					w.WriteHeader(500)
					return
				}
				for _, g := range st.Groups {
					if g.ID == r.URL.Query().Get("group") {
						h.Set("Content-Type", "text/plain")
						h.Set("Content-Disposition", "attachment; filename=hosts")
						w.Write(data[g.Path])
						return
					}
				}
				w.WriteHeader(404)
			default:
				w.WriteHeader(404)
			}
			return
		}
		switch path {
		case "/activity":
			w.WriteHeader(204)
		case "/backup-now":
			if !s.recent() {
				w.WriteHeader(401)
				return
			}
			if a.backupDB(a.db, false) != nil {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
		case "/account":
			auth.account(a, w, r)
		case "/rotate":
			auth.rotate(a, w, r)
		case "/client-config":
			if !s.recent() {
				w.WriteHeader(401)
				return
			}
			a.clientConfig(w, r)
		case "/logout":
			auth.Lock()
			delete(auth.sessions, c.Value)
			auth.Unlock()
			w.WriteHeader(204)
		case "/preview", "/commit":
			a.change(w, r, path == "/commit", s.recent())
		default:
			w.WriteHeader(404)
		}
	})
}

type Change struct {
	Revision               int64
	Action, ID, Name, Text string
	Groups, IDs            []string
	Record                 Record
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if !utf8.Valid(b) || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return hp.Invalid
	}
	return nil
}

func (b *Backup) importHosts(text string, groups []string) error {
	if len(groups) != 1 || groups[0] == allID {
		return hp.Invalid
	}
	idx := map[string]int{}
	for i, r := range b.Records {
		if slices.Contains(r.Groups, groups[0]) {
			idx[r.key()] = i
		}
	}
	found := false
	for i, line := range strings.Split(text, "\n") {
		raw, comment, _ := strings.Cut(line, "#")
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		ip, typ, e := hp.IP(f[0])
		if e != nil || len(f) < 2 || len(groups) == 0 {
			return fmt.Errorf("Invalid line %d or missing groups", i+1)
		}
		for _, s := range f[1:] {
			r := Record{s, typ, ip, strings.TrimSpace(comment), true, slices.Clone(groups)}
			if r.normalize() != nil {
				return fmt.Errorf("Invalid line %d", i+1)
			}
			found = true
			if k, ok := idx[r.key()]; ok {
				old := &b.Records[k]
				if old.Address != ip {
					old.Address = ip
					old.Comment = r.Comment
				}
			} else {
				idx[r.key()] = len(b.Records)
				b.Records = append(b.Records, r)
			}
		}
	}
	if !found {
		return errors.New("No records to import")
	}
	return nil
}

func (b *Backup) apply(c Change) error {
	i := slices.IndexFunc(b.Records, func(r Record) bool { return r.id() == c.ID })
	g := slices.IndexFunc(b.Groups, func(v Group) bool { return v.ID == c.ID })
	switch c.Action {
	case "add":
		b.Records = append(b.Records, c.Record)
	case "edit", "delete":
		if i < 0 {
			return hp.Invalid
		}
		if c.Action == "edit" {
			b.Records[i] = c.Record
		} else {
			b.Records = slices.Delete(b.Records, i, i+1)
		}
	case "create":
		b.Groups = append(b.Groups, group(c.Name))
	case "rename", "remove":
		if g < 0 || system(c.ID) {
			return hp.Invalid
		}
		if c.Action == "rename" {
			b.Groups[g].Name = c.Name
			break
		}
		for k := range b.Records {
			r := &b.Records[k]
			r.Groups = slices.DeleteFunc(r.Groups, func(id string) bool { return id == c.ID })
			if len(r.Groups) == 0 {
				return errors.New("Move exclusive records before deleting this group")
			}
		}
		b.Groups = slices.Delete(b.Groups, g, g+1)
	case "import":
		return b.importHosts(c.Text, c.Groups)
	case "enable", "disable", "remove-records":
		if len(c.IDs) == 0 {
			return hp.Invalid
		}
		ids := map[string]bool{}
		for _, id := range c.IDs {
			ids[id] = true
		}
		records := []Record{}
		for _, r := range b.Records {
			if ids[r.id()] {
				delete(ids, r.id())
				if c.Action == "remove-records" {
					continue
				}
				r.Enabled = c.Action == "enable"
			}
			records = append(records, r)
		}
		if len(ids) != 0 {
			return hp.Invalid
		}
		b.Records = records
	case "purge":
		if g < 0 {
			return hp.Invalid
		}
	case "retry", "force", "pause", "resume", "republish", "confirm":
	default:
		return hp.Invalid
	}
	return nil
}

func (a *App) change(w http.ResponseWriter, r *http.Request, commit, recent bool) {
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	var c Change
	if e != nil || decode(raw, &c) != nil {
		http.Error(w, "Invalid request", 400)
		return
	}
	s, e := a.state()
	if e != nil {
		w.WriteHeader(500)
		return
	}
	if !recent && (c.Action == "confirm" || c.Action == "republish" || c.Action == "resume" || c.Action == "pause" || c.Action == "remove") {
		w.WriteHeader(401)
		return
	}
	if s.Revision != c.Revision {
		http.Error(w, "Data changed. Refresh and review.", 409)
		return
	}
	if e = s.Backup.apply(c); e == nil {
		_, e = s.Backup.render()
	}
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	if !commit {
		json.NewEncoder(w).Encode(s.Backup)
		return
	}
	mode := "edit"
	switch c.Action {
	case "purge":
		for _, g := range s.Groups {
			if g.ID == c.ID {
				mode = g.Path
			}
		}
	case "retry", "force", "pause", "resume", "republish", "confirm":
		mode = c.Action
	}
	if e = a.save(c.Revision, s.Backup, mode); e == conflict {
		w.WriteHeader(409)
	} else if e != nil {
		w.WriteHeader(500)
	} else {
		w.WriteHeader(204)
	}
}

func secure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func cookieName(r *http.Request) string {
	if secure(r) {
		return "__Host-hp"
	}
	return "hp-session"
}
