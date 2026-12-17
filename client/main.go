package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
	hp "hostpublisher/internal"
)

type Interval int

func (i *Interval) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag != "!!int" || !regexp.MustCompile("^[1-9][0-9]{0,4}$").MatchString(n.Value) {
		return hp.Invalid
	}
	var v int
	if n.Decode(&v) != nil {
		return hp.Invalid
	}
	*i = Interval(v)
	return nil
}

type Client struct {
	hosts        atomic.Pointer[snapshot]
	accepted     stamp
	Version      string
	Base         string   `yaml:"base_url"`
	DownloadPath string   `yaml:"download_path"`
	Minimum      int64    `yaml:"min_published"`
	Bootstrap    []string `yaml:"bootstrap_dns"`
	Fallback     []string
	DNS          struct {
		TTL             uint32 `yaml:"local_ttl"`
		Adaptive        bool   `yaml:"adaptive_ttl"`
		MaxAdaptiveTTL  uint32 `yaml:"max_adaptive_ttl"`
		Cache, Upstream bool
		Servers         []string `yaml:"upstream_servers"`
		Private         []string `yaml:"private_domains"`
	}
	URL        string   `yaml:"-"`
	PSK        string   `yaml:"psk"`
	Public     string   `yaml:"signing_public_key"`
	Interval   Interval `yaml:"interval_seconds"`
	key, pub   []byte
	file, path string
	http       *http.Client
}

func (c *Client) load(file string) error {
	c.Interval = 5
	c.DNS.TTL = 10
	c.DNS.MaxAdaptiveTTL = 120
	c.DNS.Cache = true
	if hp.Config(file, c) != nil {
		return hp.Invalid
	}
	if !hp.Compatible(c.Version) {
		return hp.ErrVersion
	}
	if c.DNS.Adaptive && c.DNS.MaxAdaptiveTTL < c.DNS.TTL {
		return hp.Invalid
	}
	if !hp.Path.MatchString(c.DownloadPath) || !hp.Timestamp(c.Minimum) || c.Interval < 3 || c.Interval > 86400 || c.DNS.Upstream && len(c.DNS.Servers) == 0 {
		return hp.Invalid
	}
	seen := map[string]bool{}
	for _, v := range append([]string{c.Base}, c.Fallback...) {
		if !hp.URL(v, false) || seen[strings.ToLower(v)] {
			return hp.Invalid
		}
		seen[strings.ToLower(v)] = true
	}
	c.path = c.DownloadPath
	c.URL = c.Base + c.path
	var e error
	c.key, e = hp.Key(c.PSK)
	if e != nil {
		return e
	}
	c.pub, e = hp.Key(c.Public)
	return e
}

func main() {
	log.SetOutput(os.Stdout)
	c := Client{file: "/data/hosts", http: hp.HTTP()}
	if err := c.load("/config/client.yaml"); err != nil {
		log.Fatal("ERROR invalid client configuration: ", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	files, _ := filepath.Glob("/data/.hp-hosts-*")
	for _, f := range files {
		if st, e := os.Lstat(f); e == nil && st.Mode().IsRegular() && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid()) {
			os.Remove(f)
		}
	}
	if c.recoverLocal() != nil {
		log.Print("WARN hosts uninitialized")
	}
	f, e := c.configureDNS()
	if e != nil {
		log.Fatal("ERROR invalid DNS configuration")
	}
	f.start()
	go c.watch(ctx.Done())
	base := time.Duration(c.Interval) * time.Second
	delay := base
	last := ""
	var logged time.Time
	var repeats int
	for ctx.Err() == nil {
		start := time.Now()
		status, e := c.sync()
		if status != last || e != nil && time.Since(logged) > 5*time.Minute {
			if e != nil {
				log.Printf("WARN %s (%d repeated)", status, repeats)
			} else {
				log.Print("INFO ", status)
			}
			last = status
			logged = time.Now()
			repeats = 0
		} else if e != nil {
			repeats++
		}
		if e == nil {
			delay = base
		} else {
			delay = max(base, min(delay*2, 60*time.Second))
		}
		wait := delay - time.Since(start)
		if wait <= 0 {
			wait = delay
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
