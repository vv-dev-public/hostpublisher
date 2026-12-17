package main

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	hp "hostpublisher/internal"
)

type Config struct {
	Version    string
	Base       string `yaml:"base_url"`
	Backup     struct{ Password string }
	Cloudflare struct {
		Enabled bool
		Token   string
		Entries []struct {
			Base   string `yaml:"base_url"`
			Zone   string `yaml:"zone_id"`
			Origin string
		}
	}
	S3 struct {
		Enabled, Backup          bool
		Endpoint, Region, Bucket string
		Access                   string `yaml:"access_key"`
		Secret                   string `yaml:"secret_key"`
		Public                   string `yaml:"public_url"`
	}
}

func listener(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768, ErrorLog: log.New(io.Discard, "", 0)}
}

var zoneID = regexp.MustCompile("^[0-9a-f]{32}$")

func (a *App) configure(file string) error {
	var cfg Config
	if hp.Config(file, &cfg) != nil {
		return errors.New("invalid server.yaml")
	}
	if !hp.Compatible(cfg.Version) {
		return hp.ErrVersion
	}
	if !hp.URL(cfg.Base, false) || len([]rune(strings.TrimSpace(cfg.Backup.Password))) < 16 {
		return errors.New("check base_url and backup password (minimum 16 characters)")
	}
	a.cfg = cfg
	a.s3Origins = map[string]bool{}
	a.origin = cfg.Base
	a.entries = nil
	a.token = ""
	seen := map[string]bool{strings.ToLower(cfg.Base): true}
	s := cfg.S3
	if s.Enabled {
		if !hp.URL(s.Endpoint, false) || !strings.HasPrefix(s.Endpoint, "https://") || s.Region == "" || s.Bucket == "" || s.Access == "" || s.Secret == "" || !hp.URL(s.Public, false) || seen[strings.ToLower(s.Public)] {
			return errors.New("invalid S3 settings")
		}
		seen[strings.ToLower(s.Public)] = true
	}
	cf := cfg.Cloudflare
	if cf.Enabled {
		a.token = strings.TrimSpace(cf.Token)
		if a.token == "" || len(cf.Entries) == 0 {
			return errors.New("missing Cloudflare token or entries")
		}
		for _, v := range cf.Entries {
			if !hp.URL(v.Base, false) || !strings.HasPrefix(v.Base, "https://") || seen[strings.ToLower(v.Base)] || !zoneID.MatchString(v.Zone) || (v.Origin != "local" && !(s.Enabled && v.Origin == "s3")) {
				return errors.New("invalid Cloudflare entry")
			}
			seen[strings.ToLower(v.Base)] = true
			a.s3Origins[v.Base] = v.Origin == "s3"
			a.entries = append(a.entries, Entry{v.Base, v.Zone})
		}
	}
	return nil
}

func (a *App) openData(allowNew bool) error {
	files, e := os.ReadDir(a.dir)
	if e != nil {
		return e
	}
	if len(files) == 0 && allowNew {
		return a.open(true)
	}
	for _, f := range files {
		if f.Name() == "hp.db" && f.Type().IsRegular() {
			return a.open(false)
		}
	}
	return errors.New("database missing; check the data mount")
}

func main() {
	log.SetOutput(os.Stdout)

	a := &App{dir: "/data", api: "https://api.cloudflare.com/client/v4", http: hp.HTTP(), ready: make(chan struct{})}
	reset := len(os.Args) == 2 && os.Args[1] == "reset-password"
	if !reset {
		if len(os.Args) != 1 {
			log.Fatal("ERROR ", "usage: hp [reset-password]")
		}
		if e := a.configure("/config/server.yaml"); e != nil {
			log.Fatal("ERROR ", e)
		}
	}
	if a.cfg.Backup.Password == "replace-this-example-password" {
		log.Fatal("ERROR ", "replace the example backup password")
	}
	// Hold the directory lock through process exit, including offline resets.
	dir, e := os.Open(a.dir)
	if e != nil {
		log.Fatal("ERROR ", "cannot open /data; check ownership and permissions")
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		log.Fatal("ERROR ", "cannot lock /data; stop the other server first")
	}
	if e = a.openData(!reset); e != nil {
		log.Fatal("ERROR database unavailable, check volume, integrity and upgrade backup")
	}
	if reset {
		if e = a.resetAccount(); e != nil {
			log.Fatal("ERROR password reset failed")
		}
		log.Print("INFO Account reset. Start the server and use the new setup token.")
		return
	}

	a.configureCloud()
	a.changes = make(chan struct{}, 1)
	a.upload = make(chan string, 1)
	var pending bool
	if a.db.QueryRow("select pending from security").Scan(&pending) != nil {
		log.Fatal("ERROR ", "invalid security state")
	}
	h := a.admin("")
	if h == nil {
		log.Fatal("ERROR ", "administrator state missing or damaged")
	}
	admin, err := net.Listen("tcp", ":8081")
	if err != nil {
		log.Fatal("ERROR ", "management listener unavailable")
	}
	go func() { log.Fatal("ERROR ", listener(":8081", h).Serve(admin)) }()
	<-a.ready
	for {
		s, err := a.state()
		if err == nil {
			err = a.save(s.Revision, s.Backup, "startup")
		}
		if err == conflict {
			continue
		}
		if err != nil {
			log.Fatal("ERROR ", "recovery failed")
		}
		break
	}
	download, e := net.Listen("tcp", ":8080")
	if e != nil {
		log.Fatal("ERROR ", "download listener unavailable")
	}
	if a.cfg.S3.Enabled && a.cfg.S3.Backup {
		go a.uploads()
	}
	if pending {
		if st, e := a.state(); e == nil && !st.Restored {
			a.schedule(true)
		}
	}
	go a.backups()
	go a.worker("local", a.wake)
	if a.cfg.S3.Enabled {
		go a.worker("s3", a.s3Wake)
	}
	log.Fatal("ERROR ", listener(":8080", http.HandlerFunc(a.download)).Serve(download))
}
