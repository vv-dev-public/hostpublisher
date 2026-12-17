package main

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestAdaptiveTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(Client)
		c.DNS.TTL, c.DNS.Adaptive, c.DNS.MaxAdaptiveTTL = 5, true, 120
		f, err := c.configureDNS()
		if err != nil {
			t.Fatal(err)
		}
		load := func(raw string) {
			t.Helper()
			if err := c.loadPlain([]byte(raw)); err != nil {
				t.Fatal(err)
			}
		}
		check := func(name string, typ uint16, want uint32) {
			t.Helper()
			msg := f.answer(new(dns.Msg).SetQuestion(name+".", typ))
			if len(msg.Answer) == 0 {
				t.Fatal("missing answer", name)
			}
			for _, rr := range msg.Answer {
				if got := rr.Header().Ttl; got != want {
					t.Fatalf("%s got %d want %d", name, got, want)
				}
			}
		}
		const stable = "192.0.2.2 other.test\n"
		load(stable + "192.0.2.1 api.test\n2001:db8::1 api.test\n")
		for _, step := range []struct {
			minutes       int
			before, after uint32
		}{
			{5, 5, 10}, {10, 10, 15}, {15, 15, 30}, {30, 30, 60}, {120, 60, 120},
		} {
			time.Sleep(time.Duration(step.minutes)*time.Minute - time.Nanosecond)
			check("API.test", dns.TypeA, step.before)
			time.Sleep(time.Nanosecond)
			check("api.test", dns.TypeAAAA, step.after)
		}
		load("# hostpublisher: manual\n2001:db8::1 API.TEST\n192.0.2.1 api.test api.test\n" + stable)
		check("api.test", dns.TypeA, 120)
		c.DNS.MaxAdaptiveTTL = 45
		check("other.test", dns.TypeA, 45)
		c.DNS.MaxAdaptiveTTL = 120
		if c.loadPlain([]byte("invalid")) == nil {
			t.Fatal("invalid edit")
		}
		check("api.test", dns.TypeAAAA, 120)
		load(stable + "192.0.2.1 api.test\n2001:db8::2 api.test\n")
		check("api.test", dns.TypeA, 5)
		check("other.test", dns.TypeA, 120)
		time.Sleep(3 * time.Hour)
		load(stable + "192.0.2.1 api.test\n")
		check("api.test", dns.TypeA, 5)
		load("# empty\n")
		load(stable)
		check("other.test", dns.TypeA, 5)
		c.DNS.TTL = 20
		time.Sleep(15 * time.Minute)
		check("other.test", dns.TypeA, 20)
		c.DNS.Adaptive = false
		load(stable)
		time.Sleep(4 * time.Hour)
		check("other.test", dns.TypeA, 20)
	})
}

func TestAdaptiveConcurrentSnapshots(t *testing.T) {
	c := new(Client)
	c.DNS.TTL, c.DNS.Adaptive, c.DNS.MaxAdaptiveTTL = 5, true, 120
	f, err := c.configureDNS()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, raw := range []string{"192.0.2.1 a.test\n", "192.0.2.2 a.test\n"} {
		wg.Go(func() {
			for range 100 {
				if err := c.loadPlain([]byte(raw)); err != nil {
					t.Error(err)
					return
				}
				m := f.answer(new(dns.Msg).SetQuestion("a.test.", dns.TypeA))
				if len(m.Answer) != 1 || m.Answer[0].Header().Ttl != 5 {
					t.Error("inconsistent snapshot")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestStaleWatcherSnapshot(t *testing.T) {
	c := new(Client)
	c.DNS.Adaptive = true
	old := c.hosts.Load()
	stale, err := parseHosts([]byte("192.0.2.1 a.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.loadPlain([]byte("192.0.2.2 a.test\n")); err != nil {
		t.Fatal(err)
	}
	if c.install(stale, old) {
		t.Fatal("file watcher overwrote newer sync")
	}
}

func BenchmarkLocalAnswer(b *testing.B) {
	for _, mode := range []string{"fixed", "adaptive"} {
		b.Run(mode, func(b *testing.B) {
			c := new(Client)
			c.DNS.TTL, c.DNS.Adaptive, c.DNS.MaxAdaptiveTTL = 5, mode == "adaptive", 120
			if err := c.loadPlain([]byte("192.0.2.1 a.test\n")); err != nil {
				b.Fatal(err)
			}
			f := forwarder{c: c}
			q := new(dns.Msg).SetQuestion("a.test.", dns.TypeA)
			b.ReportAllocs()
			for b.Loop() {
				f.answer(q)
			}
		})
	}
}
