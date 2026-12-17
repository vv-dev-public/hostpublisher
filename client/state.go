package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	hp "hostpublisher/internal"
)

type stamp struct {
	Published int64
	SHA256    [32]byte
}
type table map[string][]netip.Addr

type snapshot struct {
	records     table
	stableSince map[string]time.Time
}

// Manual hosts files can reorder or repeat addresses without changing the set.
func sameAddresses(a, b []netip.Addr) bool {
	if slices.Equal(a, b) {
		return true
	}
	if len(a) == 0 || len(b) == 0 || len(a) == 1 && len(b) == 1 {
		return false
	}
	canonical := func(ips []netip.Addr) []netip.Addr {
		out := slices.Clone(ips)
		slices.SortFunc(out, netip.Addr.Compare)
		return slices.Compact(out)
	}
	return slices.Equal(canonical(a), canonical(b))
}

func parseHosts(b []byte) (table, error) {
	if len(b) > hp.Max || len(bytes.TrimSpace(b)) == 0 || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return nil, hp.Invalid
	}
	hosts := table{}
	for line := range strings.SplitSeq(string(b), "\n") {
		raw, _, _ := strings.Cut(line, "#")
		f := strings.Fields(raw)
		if len(f) == 0 {
			continue
		}
		ip, e := netip.ParseAddr(f[0])
		if e != nil || ip.Zone() != "" || len(f) < 2 {
			return nil, hp.Invalid
		}
		for _, v := range f[1:] {
			n, e := hp.Name(v)
			if e != nil {
				return nil, e
			}
			hosts[n] = append(hosts[n], ip)
		}
	}
	return hosts, nil
}

func readLocal(file string, limit int64) ([]byte, error) {
	st, e := os.Lstat(file)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil || !st.Mode().IsRegular() {
		return nil, hp.Invalid
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func (c *Client) private(name string) string {
	return filepath.Join(filepath.Dir(c.file), "private", name)
}

func (c *Client) history() (stamp, []byte, error) {
	var last stamp
	dir := c.private("")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return last, nil, e
	}
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return last, nil, hp.Invalid
	}
	raw, e := readLocal(c.private("last_published"), 1024)
	if e != nil {
		return last, nil, e
	}
	obj, e := readLocal(c.private("hosts.hp"), hp.Limit)
	if e != nil {
		return last, nil, e
	}
	if raw != nil && (json.Unmarshal(raw, &last) != nil || !hp.Timestamp(last.Published) || last.SHA256 == [32]byte{}) {
		return stamp{}, nil, hp.Invalid
	}
	if c.accepted.Published > last.Published {
		last = c.accepted
	}
	plain, ms, e := hp.Decode(obj, c.path, c.key, c.pub)
	if e == nil && ms >= last.Published {
		h := sha256.Sum256(obj)
		if ms == last.Published && last.SHA256 != h {
			return last, nil, hp.Invalid
		}
		last = stamp{ms, h}
		c.accepted = last
		if e = c.writeStamp(last); e != nil {
			return last, nil, e
		}
		return last, plain, nil
	}
	if last.Published == 0 && obj != nil {
		return last, nil, hp.Invalid
	}
	c.accepted = last
	return last, nil, nil
}

func (c *Client) writeStamp(last stamp) error {
	raw, _ := json.Marshal(last)
	return replaceChanged(c.private("last_published"), raw, 0600)
}

func replaceChanged(path string, b []byte, mode os.FileMode) error {
	same, e := hp.Compare(path, b)
	if e != nil || same {
		return e
	}
	return hp.Replace(path, b, mode)
}

func (c *Client) loadPlain(b []byte) error {
	t, e := parseHosts(b)
	if e != nil {
		return e
	}
	for !c.install(t, c.hosts.Load()) {
		// A file watcher published a snapshot while we were loading.
	}
	return nil
}

func (c *Client) install(t table, old *snapshot) bool {
	next := &snapshot{records: t}
	if c.DNS.Adaptive {
		next.stableSince = make(map[string]time.Time, len(t))
		now := time.Now()
		for name, ips := range t {
			since := now
			if old != nil && sameAddresses(old.records[name], ips) {
				since = old.stableSince[name]
			}
			next.stableSince[name] = since
		}
	}
	return c.hosts.CompareAndSwap(old, next)
}

func (c *Client) recoverLocal() error {
	b, e := readLocal(c.file, hp.Max)
	if e != nil {
		return e
	}
	if c.loadPlain(b) == nil {
		return nil
	}
	if hp.Manual(b) {
		return hp.Invalid
	}
	_, plain, e := c.history()
	if e != nil || plain == nil {
		return hp.Invalid
	}
	if e = hp.Replace(c.file, plain, 0640); e != nil {
		return e
	}
	return c.loadPlain(plain)
}

func (c *Client) watch(done <-chan struct{}) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	var prior, loaded []byte
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			// Never let an older file sample overwrite a newer sync snapshot.
			old := c.hosts.Load()
			b, e := readLocal(c.file, hp.Max)
			if e == nil && bytes.Equal(b, prior) && !bytes.Equal(b, loaded) {
				if t, err := parseHosts(b); err == nil && c.install(t, old) {
					loaded = b
				}
			}
			prior = b
		}
	}
}

func (c *Client) sync() (string, error) {
	before, e := readLocal(c.file, hp.Max)
	if e != nil {
		return "local file unreadable", e
	}
	if hp.Manual(before) {
		return "manual", c.loadPlain(before)
	}
	if before != nil {
		if _, e = parseHosts(before); e != nil && c.hosts.Load() != nil {
			return "invalid local edit", e
		}
	}
	last, _, e := c.history()
	if e != nil {
		return "local state unavailable", e
	}
	floor := last.Published
	if floor == 0 {
		floor = c.Minimum
	}
	for i, url := range append([]string{c.URL}, c.Fallback...) {
		if i != 0 {
			url += c.path
		}
		obj, _, e := hp.Fetch(c.http, url)
		if e != nil {
			continue
		}
		plain, ms, e := hp.Decode(obj, c.path, c.key, c.pub)
		h := sha256.Sum256(obj)
		if e != nil || ms < floor || ms > time.Now().UnixMilli()+30000 || ms == last.Published && h != last.SHA256 {
			continue
		}
		current, e := readLocal(c.file, hp.Max)
		if e != nil || !bytes.Equal(before, current) {
			return "local edit pending", hp.Invalid
		}
		next := stamp{ms, h}
		if e = replaceChanged(c.private("hosts.hp"), obj, 0600); e != nil {
			return "backup write failed", e
		}
		c.accepted = next
		if e = c.writeStamp(next); e != nil {
			return "state write failed", e
		}
		current, e = readLocal(c.file, hp.Max)
		if e != nil || !bytes.Equal(before, current) {
			return "local edit pending", hp.Invalid
		}
		if e = replaceChanged(c.file, plain, 0640); e != nil {
			return "hosts write failed", e
		}
		if !bytes.Equal(before, plain) || c.hosts.Load() == nil {
			if e = c.loadPlain(plain); e != nil {
				return "invalid data", e
			}
		}
		if i == 0 {
			return "primary", nil
		}
		return "fallback", nil
	}
	return "download or validation failed", hp.Invalid
}
