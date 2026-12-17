package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	hp "hostpublisher/internal"
)

func TestDNS(t *testing.T) {
	c := Client{http: hp.HTTP()}
	c.DNS.TTL = 10
	c.DNS.Cache = true
	c.DNS.Private = []string{"*.Home.test.", "**.int.test", "secret.test"}
	f, e := c.configureDNS()
	if e != nil {
		t.Fatal(e)
	}
	ask := func(name string, typ uint16) *dns.Msg { return f.answer(new(dns.Msg).SetQuestion(name+".", typ)) }
	if ask("local", 1).Rcode != dns.RcodeServerFailure {
		t.Fatal("cold")
	}
	if c.loadPlain([]byte("192.0.2.1 LoCal\n2001:db8::1 local\n")) != nil {
		t.Fatal("load")
	}
	for _, typ := range []uint16{1, 28} {
		if m := ask("local", typ); len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 10 {
			t.Fatal("local")
		}
	}
	if ask("outside", 1).Rcode != dns.RcodeRefused {
		t.Fatal("disabled")
	}
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		q.Unpack(b)
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 3600 IN A 192.0.2.3")
		m.Answer = []dns.RR{rr}
		b, _ = m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	defer srv.Close()
	c.DNS.Upstream = true
	c.DNS.Servers = []string{srv.URL}
	f, e = c.configureDNS()
	if e != nil {
		t.Fatal(e)
	}
	f.upstream.web = srv.Client()
	for _, name := range []string{"a.home.test", "x.y.int.test", "secret.test", "local"} {
		if len(ask(name, 15).Answer) > 0 {
			t.Fatal(name)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("leak")
	}
	for _, n := range []string{"home.test", "a.b.home.test", "int.test", "x.secret.test"} {
		if len(ask(n, 1).Answer) != 1 {
			t.Fatal(n)
		}
	}
	for k, v := range f.cache {
		v.start = v.start.Add(-time.Second)
		f.cache[k] = v
	}
	if ask("home.test", 1).Answer[0].Header().Ttl != 3599 || calls.Load() != 4 {
		t.Fatal("ttl")
	}
	for i := range 101 {
		ask(fmt.Sprintf("x%d.test", i), 1)
	}
	if len(f.cache) != 100 {
		t.Fatal("LRU")
	}
	c.loadPlain([]byte(hp.Empty))
	ask("home.test", 1)
	if len(f.cache) != 1 {
		t.Fatal("invalidate")
	}
	rr, _ := dns.NewRR("test. 300 IN SOA ns.test. admin.test. 1 2 3 4 60")
	if lifetime(&dns.Msg{Ns: []dns.RR{rr}}) != 60 {
		t.Fatal("negative")
	}
	rr.Header().Ttl = 0
	if lifetime(&dns.Msg{Ns: []dns.RR{rr}}) != 0 {
		t.Fatal("zero")
	}
}

func TestMixedTCP(t *testing.T) {
	tcp, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	udp, e := net.ListenPacket("udp", tcp.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	var n atomic.Int32
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		n.Add(1)
		m := new(dns.Msg).SetReply(q)
		m.Truncated = w.RemoteAddr().Network() == "udp"
		m.Rcode = dns.RcodeNameError
		w.WriteMsg(m)
	})
	a, b := dns.Server{Listener: tcp, Handler: h}, dns.Server{PacketConn: udp, Handler: h}
	go a.ActivateAndServe()
	go b.ActivateAndServe()
	defer a.Shutdown()
	defer b.Shutdown()
	r, _ := newResolver([]string{tcp.Addr().String(), "https://127.0.0.1:1/dns-query"})
	q := new(dns.Msg).SetQuestion("test.", 1)
	if m := r.resolve(t.Context(), q); m == nil || m.Rcode != dns.RcodeNameError || n.Load() != 2 {
		t.Fatal("fallback")
	}
	r.plain = nil
	if r.resolve(t.Context(), q) != nil || n.Load() != 2 {
		t.Fatal("DoH leak")
	}
}
