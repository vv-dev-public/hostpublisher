package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	hp "hostpublisher/internal"
)

type resolver struct {
	doh, plain []string
	web        *http.Client
	mu         sync.Mutex
	failed     map[string]time.Time
}

func newResolver(servers []string) (*resolver, error) {
	r := &resolver{web: hp.HTTP(), failed: map[string]time.Time{}}
	for _, s := range servers {
		if strings.HasPrefix(s, "https://") {
			u, e := url.Parse(s)
			if e != nil || u.User != nil || u.Fragment != "" || !hp.URL("https://"+u.Host, false) {
				return nil, hp.Invalid
			}
			r.doh = append(r.doh, s)
			continue
		}
		if ip, e := netip.ParseAddr(s); e == nil {
			s = netip.AddrPortFrom(ip, 53).String()
		}
		addr, e := netip.ParseAddrPort(s)
		if e != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Port() == 1053 && addr.Addr().IsLoopback() {
			return nil, hp.Invalid
		}
		r.plain = append(r.plain, s)
	}
	if len(r.plain) > 0 {
		bootstrap := &resolver{plain: r.plain, failed: map[string]time.Time{}}
		r.web.Transport.(*http.Transport).DialContext = bootstrap.dial
	}
	return r, nil
}

func (r *resolver) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, address)
	}
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg).SetQuestion(dns.Fqdn(host), typ)
		resp := r.resolve(ctx, q)
		if resp == nil {
			continue
		}
		name := q.Question[0].Name
		for range 10 {
			alias := ""
			for _, rr := range resp.Answer {
				if !strings.EqualFold(rr.Header().Name, name) {
					continue
				}
				var ip net.IP
				switch v := rr.(type) {
				case *dns.A:
					ip = v.A
				case *dns.AAAA:
					ip = v.AAAA
				case *dns.CNAME:
					alias = v.Target
				}
				if ip != nil {
					conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if e == nil {
						return conn, nil
					}
				}
			}
			if alias == "" {
				break
			}
			name = alias
		}
	}
	return nil, hp.Invalid
}

func (r *resolver) query(ctx context.Context, s string, q *dns.Msg) *dns.Msg {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if !strings.HasPrefix(s, "https://") {
		c := dns.Client{Net: "udp", Timeout: 2 * time.Second}
		m, _, e := c.ExchangeContext(ctx, q, s)
		if e == nil && m.Truncated {
			c.Net = "tcp"
			m, _, e = c.ExchangeContext(ctx, q, s)
		}
		if e != nil {
			return nil
		}
		return m
	}
	wire, e := q.Pack()
	if e != nil {
		return nil
	}
	req, e := http.NewRequestWithContext(ctx, "POST", s, bytes.NewReader(wire))
	if e != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, e := r.web.Do(req)
	if e != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || strings.Split(resp.Header.Get("Content-Type"), ";")[0] != "application/dns-message" {
		return nil
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
	m := new(dns.Msg)
	if e != nil || len(data) > 65535 || m.Unpack(data) != nil {
		return nil
	}
	return m
}

func (r *resolver) resolve(ctx context.Context, q *dns.Msg) *dns.Msg {
	for _, list := range [][]string{r.doh, r.plain} {
		for _, s := range list {
			r.mu.Lock()
			skip := time.Now().Before(r.failed[s])
			r.mu.Unlock()
			if skip {
				continue
			}
			m := r.query(ctx, s, q)
			if m != nil && m.Response && !m.Truncated && m.Id == q.Id && len(m.Question) == 1 && m.Question[0] == q.Question[0] && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) {
				return m
			}
			if ctx.Err() != nil {
				return nil
			}
			r.mu.Lock()
			r.failed[s] = time.Now().Add(time.Second)
			r.mu.Unlock()
		}
	}
	return nil
}
