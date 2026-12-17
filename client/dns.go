package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	hp "hostpublisher/internal"
)

type cached struct {
	msg   *dns.Msg
	start time.Time
	ttl   uint32
	used  uint64
}
type forwarder struct {
	c        *Client
	upstream *resolver
	mu       sync.Mutex
	cache    map[string]cached
	version  *snapshot
	seq      uint64
	slots    chan struct{}
}

func (c *Client) configureDNS() (*forwarder, error) {
	boot, e := newResolver(c.Bootstrap)
	if e != nil {
		return nil, e
	}
	if len(c.Bootstrap) > 0 {
		c.http.Transport.(*http.Transport).DialContext = boot.dial
	}
	up, e := newResolver(c.DNS.Servers)
	if e != nil {
		return nil, e
	}
	for i, v := range c.DNS.Private {
		prefix := ""
		if strings.HasPrefix(v, "**.") {
			prefix = "**."
		} else if strings.HasPrefix(v, "*.") {
			prefix = "*."
		}
		n, e := hp.Name(strings.TrimPrefix(v, prefix))
		if e != nil {
			return nil, e
		}
		c.DNS.Private[i] = prefix + n
	}
	return &forwarder{c: c, upstream: up, cache: map[string]cached{}, slots: make(chan struct{}, 64)}, nil
}

func private(name string, rules []string) bool {
	for _, v := range rules {
		if v == name {
			return true
		}
		if strings.HasPrefix(v, "**.") && strings.HasSuffix(name, v[2:]) {
			return true
		}
		if strings.HasPrefix(v, "*.") {
			_, suffix, ok := strings.Cut(name, ".")
			if ok && suffix == v[2:] {
				return true
			}
		}
	}
	return false
}

func records(m *dns.Msg) []dns.RR {
	var out []dns.RR
	for _, list := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range list {
			if rr.Header().Rrtype != dns.TypeOPT {
				out = append(out, rr)
			}
		}
	}
	return out
}

func lifetime(m *dns.Msg) uint32 {
	ttl := ^uint32(0)
	neg := m.Rcode == dns.RcodeNameError || len(m.Answer) == 0
	soa := false
	for _, rr := range records(m) {
		ttl = min(ttl, rr.Header().Ttl)
		if v, ok := rr.(*dns.SOA); ok && neg {
			soa = true
			ttl = min(ttl, v.Minttl)
		}
	}
	if neg && !soa {
		return 0
	}
	return ttl
}

func (f *forwarder) lookup(q *dns.Msg, version *snapshot) *dns.Msg {
	req := q.Copy()
	req.Id = 0
	wire, _ := req.Pack()
	key := string(wire)
	now := time.Now()
	f.mu.Lock()
	if f.version != version {
		clear(f.cache)
		f.version = version
	}
	f.seq++
	if v, ok := f.cache[key]; ok {
		elapsed := uint32(now.Sub(v.start) / time.Second)
		if elapsed < v.ttl {
			v.used = f.seq
			f.cache[key] = v
			f.mu.Unlock()
			m := v.msg.Copy()
			m.Id = q.Id
			for _, rr := range records(m) {
				rr.Header().Ttl -= elapsed
			}
			return m
		}
		delete(f.cache, key)
	}
	f.mu.Unlock()
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req.Id = dns.Id()
	m := f.upstream.resolve(ctx, req)
	if m == nil {
		return nil
	}
	m.Id = q.Id
	if ttl := lifetime(m); f.c.DNS.Cache && ttl != 0 {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.c.hosts.Load() != version {
			return nil
		}
		if len(f.cache) >= 100 {
			var oldest string
			age := ^uint64(0)
			for k, v := range f.cache {
				if v.used < age {
					age = v.used
					oldest = k
				}
			}
			delete(f.cache, oldest)
		}
		f.seq++
		f.cache[key] = cached{m.Copy(), time.Now(), ttl, f.seq}
	}
	return m
}

func (c *Client) localTTL(hosts *snapshot, name string) uint32 {
	base := c.DNS.TTL
	if !c.DNS.Adaptive {
		return base
	}
	age := time.Since(hosts.stableSince[name])
	var target uint32
	switch {
	case age >= 3*time.Hour:
		target = 120
	case age >= time.Hour:
		target = 60
	case age >= 30*time.Minute:
		target = 30
	case age >= 15*time.Minute:
		target = 15
	case age >= 5*time.Minute:
		target = 10
	default:
		return base
	}
	return min(c.DNS.MaxAdaptiveTTL, max(base, target))
}

func (f *forwarder) answer(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	m.RecursionAvailable = f.c.DNS.Upstream
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Question[0].Qclass != dns.ClassINET || len(q.Answer)+len(q.Ns) != 0 {
		m.Rcode = dns.RcodeRefused
		return m
	}
	for _, rr := range q.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			m.Rcode = dns.RcodeRefused
			return m
		}
	}
	ask := q.Question[0]
	name := strings.TrimSuffix(strings.ToLower(ask.Name), ".")
	hosts := f.c.hosts.Load()
	if hosts != nil {
		if ips, ok := hosts.records[name]; ok {
			m.Authoritative = true
			h := dns.RR_Header{Name: ask.Name, Rrtype: ask.Qtype, Class: dns.ClassINET, Ttl: f.c.localTTL(hosts, name)}
			for _, ip := range ips {
				if ip.Is4() && ask.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{Hdr: h, A: ip.AsSlice()})
				}
				if ip.Is6() && ask.Qtype == dns.TypeAAAA {
					m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: ip.AsSlice()})
				}
			}
			return m
		}
	}
	if private(name, f.c.DNS.Private) || !f.c.DNS.Upstream || strings.Contains(name, "\\") {
		m.Rcode = dns.RcodeRefused
		if hosts == nil {
			m.Rcode = dns.RcodeServerFailure
		}
		return m
	}
	if v := f.lookup(q, hosts); v != nil {
		return v
	}
	m.Rcode = dns.RcodeServerFailure
	return m
}

func (f *forwarder) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := f.answer(q)
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		size := 512
		if opt := q.IsEdns0(); opt != nil {
			size = min(1232, int(opt.UDPSize()))
		}
		m.Truncate(size)
	}
	w.WriteMsg(m)
}

func (f *forwarder) start() {
	for _, network := range []string{"udp", "tcp"} {
		go func() {
			if dns.ListenAndServe(":1053", network, f) != nil {
				log.Fatal("ERROR DNS listener unavailable")
			}
		}()
	}
}
