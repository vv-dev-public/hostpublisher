package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	hp "hostpublisher/internal"
	_ "modernc.org/sqlite"
)

type Entry struct {
	Base string
	Zone string
}
type App struct {
	s3Wake             chan struct{}
	results            map[string][]Task
	bucket             *s3.Client
	s3Origins          map[string]bool
	backupMu           sync.Mutex
	lastUpload         atomic.Int64
	uploadFailed       atomic.Bool
	lastBackup         atomic.Int64
	changes            chan struct{}
	urgent             atomic.Bool
	upload             chan string
	cfg                Config
	writeMu            sync.Mutex
	ready              chan struct{}
	db                 *sql.DB
	dir                string
	live               atomic.Pointer[map[string][]byte]
	sign               ed25519.PrivateKey
	entries            []Entry
	origin, token, api string
	http               *http.Client
	wake               chan struct{}
}
type Task struct {
	Origin string
	Entry
	Phase, Error, LastPurge, LastVerified string
	Since, Next, Purged, Verified         int64
	Attempts                              int
}
type Publication struct {
	Path      string
	Target    int64
	Hash      string
	Tasks     []Task
	Published int64
	Digest    string
	Object    []byte `json:"-"`
}

const schema = `
create table meta(rev integer not null);
insert into meta values(0);
create table groups(id text primary key,name text unique not null,path text unique not null);
create table records(name text,type text,address text not null,comment text not null,enabled integer not null,primary key(name,type));
create table links(name text,type text,gid text references groups(id),foreign key(name,type) references records(name,type),primary key(name,type,gid));
create table cooldown(zone text primary key,until_time integer not null);
create table publications(path text primary key,target integer,hash text,tasks text,object blob,previous blob);
pragma user_version=1;`

func (a *App) open(init bool) (err error) {
	file := filepath.Join(a.dir, "hp.db")
	if init {
		f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return e
		}
		f.Close()
	}
	db, e := sql.Open("sqlite", "file:"+file+"?mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if e != nil {
		return e
	}
	db.SetMaxOpenConns(1)
	defer func() {
		if err != nil {
			db.Close()
		}
	}()
	var version int
	if !init && db.QueryRow("pragma user_version").Scan(&version) == nil && version == 4 {
		if a.backupDB(db, true) != nil {
			return errors.New("pre-upgrade backup failed")
		}
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if init {
		if _, e = tx.Exec(schema); e != nil {
			return e
		}
	}
	var v, broken int
	var check string
	if tx.QueryRow("pragma user_version").Scan(&v) != nil || v < 4 && !init || v > 5 ||
		tx.QueryRow("pragma integrity_check").Scan(&check) != nil || check != "ok" ||
		tx.QueryRow("select count(*) from pragma_foreign_key_check").Scan(&broken) != nil || broken != 0 {
		return hp.Invalid
	}
	if init {
		for _, g := range systemGroups() {
			if _, e = tx.Exec("insert into groups values(?,?,?)", g.ID, g.Name, g.Path); e != nil {
				return e
			}
		}
		if e = createIdentity(tx); e != nil {
			return e
		}
		if _, e = tx.Exec(securitySchema + "insert into security(id) values(1)"); e != nil {
			return e
		}
	}
	sign, e := loadIdentity(tx)
	if e != nil {
		return e
	}
	if v < 5 {
		if !init {
			var old []byte
			var h string
			if tx.QueryRow("select psk,checksum from security where id=1").Scan(&old, &h) != nil || len(old) != 32 || digest(old) != h || bytes.Equal(sign.Seed(), old) {
				return hp.Invalid
			}

			if _, e = tx.Exec("alter table security drop column psk;alter table security drop column checksum"); e != nil {
				return e
			}
		}
		if e = migrate(tx); e != nil {
			return e
		}
	}
	st, e := snapshot(tx)
	if e != nil {
		return e
	}
	if _, e = st.Backup.render(); e != nil {
		return e
	}
	for _, g := range st.Groups {
		k, err := groupKey(tx, g.Path)
		if err != nil {
			return err
		}
		if bytes.Equal(k, sign.Seed()) {
			return errSharedKey
		}
	}
	var count int
	if tx.QueryRow("select count(*) from security where id=1 and ((pending=1 and username='' and length(credential)=0) or (pending=0 and username!='' and length(credential)=64))").Scan(&count) != nil || count != 1 {
		return hp.Invalid
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	a.results = map[string][]Task{}
	a.db = db
	a.sign = sign
	a.wake = make(chan struct{}, 1)
	a.s3Wake = make(chan struct{}, 1)
	return nil
}

func each(tx *sql.Tx, q string, fn func(*sql.Rows) error) error {
	rows, e := tx.Query(q)
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		if e = fn(rows); e != nil {
			return e
		}
	}
	return rows.Err()
}

type State struct {
	Backup
	Paused, Restored bool
	Revision         int64
	Status           []Publication
}

func snapshot(tx *sql.Tx) (State, error) {
	s := State{Backup: Backup{backupVersion, []Group{}, []Record{}}, Status: []Publication{}}
	if e := tx.QueryRow("select rev,paused,restored from meta").Scan(&s.Revision, &s.Paused, &s.Restored); e != nil {
		return s, e
	}
	if e := each(tx, "select id,name,path from groups order by name", func(row *sql.Rows) error {
		var g Group
		if e := row.Scan(&g.ID, &g.Name, &g.Path); e != nil {
			return e
		}
		s.Groups = append(s.Groups, g)
		return nil
	}); e != nil {
		return s, e
	}
	if e := each(tx, "select name,type,address,comment,enabled,gid from records order by name,type,gid", func(row *sql.Rows) error {
		var r Record
		var id string
		if e := row.Scan(&r.Name, &r.Type, &r.Address, &r.Comment, &r.Enabled, &id); e != nil {
			return e
		}
		r.Groups = []string{id}
		s.Records = append(s.Records, r)
		return nil
	}); e != nil {
		return s, e
	}
	e := each(tx, "select path,target,hash,object,published,digest from publications order by path", func(row *sql.Rows) error {
		var p Publication

		if e := row.Scan(&p.Path, &p.Target, &p.Hash, &p.Object, &p.Published, &p.Digest); e != nil {
			return e
		}
		if !hp.Path.MatchString(p.Path) {
			return hp.Invalid
		}
		s.Status = append(s.Status, p)
		return nil
	})
	return s, e
}

func (a *App) state() (State, error) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	tx, e := a.db.Begin()
	if e != nil {
		return State{}, e
	}
	defer tx.Rollback()
	s, e := snapshot(tx)
	for i, p := range s.Status {
		s.Status[i].Tasks = slices.Clone(a.results[p.Path])
		if s.Status[i].Tasks == nil {
			s.Status[i].Tasks = []Task{}
		}
	}
	return s, e
}

func writeBusiness(tx *sql.Tx, b Backup) error {
	if _, e := tx.Exec("delete from records;delete from groups;update meta set rev=rev+1"); e != nil {
		return e
	}
	for _, g := range b.Groups {
		if _, e := tx.Exec("insert into groups values(?,?,?)", g.ID, g.Name, g.Path); e != nil {
			return e
		}
	}
	for _, r := range b.Records {
		for _, id := range r.Groups {
			if _, e := tx.Exec("insert into records values(?,?,?,?,?,?)", r.Name, r.Type, r.Address, r.Comment, r.Enabled, id); e != nil {
				return e
			}
		}
	}
	return nil
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

var conflict = errors.New("stale revision")

func migrate(tx *sql.Tx) error {
	_, e := tx.Exec(`
 create table grouped(name text,type text,address text not null,comment text not null,enabled integer not null,gid text references groups(id),primary key(name,type,gid));
 insert into grouped select name,type,address,comment,enabled,gid from records left join links using(name,type);
 drop table links;drop table records;alter table grouped rename to records;
 alter table meta add column initialized integer not null default 0;
 update meta set initialized=1 where (select pending from security)=0;
 alter table meta add column paused integer not null default 0;
 alter table meta add column restored integer not null default 0;
 alter table meta add column prefix text not null default '';
 create table keys(path text primary key,psk blob unique not null,checksum text not null);
 drop table publications;
 create table publications(path text primary key,target integer,hash text,object blob,published integer,digest text);
 pragma user_version=5;`)
	if e != nil {
		return e
	}
	if _, e = tx.Exec("update meta set prefix=?", "db-backup-"+random()+"/"); e != nil {
		return e
	}
	return each(tx, "select path from groups", func(r *sql.Rows) error {
		var path string
		if e := r.Scan(&path); e != nil {
			return e
		}
		return setKey(tx, path, newKey())
	})
}

func setKey(tx *sql.Tx, path string, k []byte) error {
	_, e := tx.Exec("insert into keys values(?,?,?) on conflict(path) do update set psk=excluded.psk,checksum=excluded.checksum", path, k, digest(k))
	return e
}

func groupKey(tx *sql.Tx, path string) ([]byte, error) {
	var k []byte
	var h string
	if tx.QueryRow("select psk,checksum from keys where path=?", path).Scan(&k, &h) != nil || len(k) != 32 || digest(k) != h {
		return nil, errors.New("missing or damaged group key")
	}
	return k, nil
}

func nextTime(last, now int64) (int64, error) {
	ms := max(now, last+1)
	if !hp.Timestamp(ms) || ms > now+30000 {
		return 0, errors.New("clock rollback")
	}
	return ms, nil
}

func newKey() []byte { key := make([]byte, 32); rand.Read(key); return key }

func (a *App) save(rev int64, b Backup, mode string) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	tx, e := a.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	old, e := snapshot(tx)
	if e != nil {
		return e
	}
	if old.Revision != rev {
		return conflict
	}
	if old.Restored && mode != "confirm" && mode != "startup" {
		return conflict
	}
	if mode == "confirm" {
		if !old.Restored {
			return conflict
		}
		old.Restored = false
		old.Paused = false
	}
	if mode == "pause" || mode == "resume" {
		old.Paused = mode == "pause"
	}
	rotate := ""
	if strings.HasPrefix(mode, "rotate:") {
		for _, g := range old.Groups {
			if g.ID == strings.TrimPrefix(mode, "rotate:") {
				rotate = g.Path
			}
		}
		if rotate == "" {
			return hp.Invalid
		}
	}
	if rotate != "" || mode == "pause" || mode == "resume" || mode == "confirm" || mode == "republish" {
		if _, e = tx.Exec("update meta set rev=rev+1,paused=?,restored=?", old.Paused, old.Restored); e != nil {
			return e
		}
	}
	if _, e = old.Backup.render(); e != nil {
		return e
	}
	plain, e := b.render()
	if e != nil {
		return e
	}
	if mode == "edit" {
		if e = writeBusiness(tx, b); e != nil {
			return e
		}
	}
	if _, e = tx.Exec("delete from keys where path not in (select path from groups)"); e != nil {
		return e
	}
	results := map[string][]Task{}
	live := map[string][]byte{}
	known := map[string]bool{}
	for _, g := range old.Groups {
		known[g.Path] = true
	}
	existing := map[string]Publication{}
	for _, p := range old.Status {
		existing[p.Path] = p
		if _, ok := plain[p.Path]; !ok {
			plain[p.Path] = nil
		}
	}
	for path, data := range plain {
		p := existing[path]
		p.Tasks = a.results[path]
		p.Path = path
		changed := p.Hash != digest(data) || mode == "confirm" || mode == "republish" || path == rotate
		if data != nil {
			if !known[path] || path == rotate {
				if e = setKey(tx, path, newKey()); e != nil {
					return e
				}
			}
			key, err := groupKey(tx, path)
			if err != nil {
				return err
			}
			if changed {
				p.Published, e = nextTime(p.Published, time.Now().UnixMilli())
				if e != nil {
					return e
				}
				p.Object, e = hp.SealAt(data, path, key, a.sign, p.Published)
				if e != nil {
					return e
				}
				p.Digest = digest(p.Object)
			} else {
				decoded, ms, err := hp.Decode(p.Object, path, key, a.sign.Public().(ed25519.PublicKey))
				if err != nil || ms != p.Published || digest(decoded) != p.Hash || digest(p.Object) != p.Digest {
					return hp.Invalid
				}
			}
			if !old.Restored {
				live[path] = p.Object
			}
		} else {
			p.Object = nil
			p.Digest = ""
		}
		p.Hash = digest(data)
		reset := changed || mode == "force" || mode == path || mode == "resume"
		tasks := []Task{}
		entries := a.entries
		if a.cfg.S3.Enabled {
			entries = append([]Entry{{Base: a.cfg.S3.Public}}, entries...)
		}
		for _, entry := range entries {
			origin := "local"
			if a.s3Origins[entry.Base] || entry.Zone == "" {
				origin = "s3"
			}
			t := Task{Entry: entry, Origin: origin}
			for _, prior := range p.Tasks {
				if prior.Entry == entry && prior.Origin == origin {
					t = prior
					break
				}
			}
			if reset || t.Phase == "" || mode == "inspect" || mode == "startup" && t.Phase == "done" {
				t.Phase = "origin"
				if (mode == "inspect" || mode == "startup") && entry.Zone != "" && !changed {
					t.Phase = "inspect"
				}
				t.Since = time.Now().Unix()
				t.Next = 0
				t.Attempts = 0
				t.Error = ""
			} else if mode == "retry" && t.Phase != "done" {
				t.Next = 0
			}
			tasks = append(tasks, t)
		}
		results[path] = tasks
		if !reset && slices.Equal(tasks, p.Tasks) {
			continue
		}
		if _, e = tx.Exec("insert or replace into publications values(?,?,?,?,?,?)", path, p.Target+1, p.Hash, p.Object, p.Published, p.Digest); e != nil {
			return e
		}
	}
	if e = tx.Commit(); e == nil {
		a.results = results
		a.live.Store(&live)
		if mode == "edit" || rotate != "" || mode == "confirm" || mode == "republish" {
			a.schedule(rotate != "" || len(old.Groups) != len(b.Groups) || mode == "confirm")
		}
		select {
		case a.s3Wake <- struct{}{}:
		default:
		}
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
	return e
}

func allDone(p Publication) bool {
	for _, t := range p.Tasks {
		if t.Phase != "done" {
			return false
		}
	}
	return true
}
