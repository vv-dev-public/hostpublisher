package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	hp "hostpublisher/internal"
)

const backupMax = 128 << 20
const magic = "HPB\x01"

func backupCipher(password string, salt []byte) cipher.AEAD {
	block, _ := aes.NewCipher(hashPassword([]byte(password), salt))
	g, _ := cipher.NewGCM(block)
	return g
}

func encryptBackup(raw []byte, password string, randomBytes []byte) ([]byte, error) {
	if len([]rune(password)) < 16 || len(raw) > backupMax || len(randomBytes) != 28 {
		return nil, hp.Invalid
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, e := w.Write(raw); e != nil {
		return nil, e
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	header := append([]byte(magic), randomBytes...)
	g := backupCipher(password, header[4:20])
	return g.Seal(header, header[20:], buf.Bytes(), header), nil
}

func decryptBackup(data []byte, password string) ([]byte, error) {
	if len(data) < 48 || len(data) > backupMax+(1<<20) || string(data[:4]) != magic || len([]rune(password)) < 16 {
		return nil, hp.Invalid
	}
	z, e := backupCipher(password, data[4:20]).Open(nil, data[20:32], data[32:], data[:32])
	if e != nil {
		return nil, hp.Invalid
	}
	buf := bytes.NewReader(z)
	r, e := gzip.NewReader(buf)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	r.Multistream(false)
	b, e := io.ReadAll(io.LimitReader(r, backupMax+1))
	if e != nil || len(b) > backupMax || buf.Len() != 0 {
		return nil, hp.Invalid
	}
	return b, nil
}

var backupName = regexp.MustCompile(`^db-backup-[0-9]{13}-[a-f0-9]{32}\.db\.gz\.enc$`)

func expired(names []string, now int64) []string {
	var valid, drop []string
	for _, v := range names {
		if backupName.MatchString(v) {
			valid = append(valid, v)
		}
	}
	slices.Sort(valid)
	first := slices.IndexFunc(valid, func(v string) bool { ms, _ := strconv.ParseInt(v[10:23], 10, 64); return ms > now-3600000 })
	for first >= 0 && len(valid)-first > 5 {
		drop = append(drop, valid[first+1])
		valid = slices.Delete(valid, first+1, first+2)
	}
	if len(valid) > 7 {
		drop = append(drop, valid[:len(valid)-7]...)
	}
	return drop
}

func (a *App) backupDB(db *sql.DB, upgrade bool) error {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if len([]rune(a.cfg.Backup.Password)) < 16 {
		return hp.Invalid
	}
	dir := filepath.Join(a.dir, "backups")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	// Serialize on the only SQLite connection, without leaving a plaintext snapshot.
	conn, e := db.Conn(context.Background())
	if e != nil {
		return e
	}
	var raw []byte
	e = conn.Raw(func(driver any) error {
		serializer, ok := driver.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return hp.Invalid
		}
		var err error
		raw, err = serializer.Serialize()
		return err
	})
	conn.Close()
	if e != nil || len(raw) == 0 || len(raw) > backupMax {
		return hp.Invalid
	}
	nonce := make([]byte, 28)
	rand.Read(nonce)
	data, e := encryptBackup(raw, a.cfg.Backup.Password, nonce)
	if e != nil {
		return e
	}
	now := time.Now().UnixMilli()
	name := fmt.Sprintf("db-backup-%d-%s.db.gz.enc", now, random())
	if upgrade {
		name = "pre-upgrade-" + name
	}
	if e = hp.Replace(filepath.Join(dir, name), data, 0600); e != nil || upgrade {
		return e
	}
	list, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	var names []string
	for _, v := range list {
		if v.Type().IsRegular() {
			names = append(names, v.Name())
		}
	}
	for _, old := range expired(names, now) {
		if e = os.Remove(filepath.Join(dir, old)); e != nil {
			return e
		}
	}
	a.lastBackup.Store(now)
	if a.cfg.S3.Enabled && a.cfg.S3.Backup && a.upload != nil {
		select {
		case a.upload <- name:
		default:
			select {
			case <-a.upload:
			default:
			}
			a.upload <- name
		}
	}
	return nil
}

func (a *App) schedule(urgent bool) {
	if a.changes == nil {
		return
	}
	if urgent {
		a.urgent.Store(true)
	}
	select {
	case a.changes <- struct{}{}:
	default:
	}
}

func (a *App) backups() {
	var report hp.Reporter
	for range a.changes {
		deadline := time.Now().Add(5 * time.Minute)
	wait:
		for !a.urgent.Swap(false) {
			select {
			case <-a.changes:
			case <-time.After(min(time.Minute, time.Until(deadline))):
				break wait
			}
		}
		if a.backupDB(a.db, false) != nil {
			report.Result("local backup failed")
			time.Sleep(time.Minute)
			a.schedule(true)
		} else {
			report.Result("")
		}
	}
}

func (a *App) restore(data []byte, password string) error {
	raw, e := decryptBackup(data, password)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp(a.dir, ".restore-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "hp.db")
	if e = hp.Replace(file, raw, 0600); e != nil {
		return e
	}
	candidate := &App{dir: dir, cfg: a.cfg}
	if e = candidate.open(false); e != nil {
		return e
	}
	defer candidate.db.Close()
	auth, token, e := candidate.authentication(time.Hour)
	if e != nil || token != "" || auth.user == "" {
		return hp.Invalid
	}
	st, e := candidate.state()
	if e != nil {
		return e
	}
	if e = candidate.save(st.Revision, st.Backup, "startup"); e != nil {
		return e
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if _, e = a.db.Exec("attach database ? as src", file); e != nil {
		return e
	}
	defer a.db.Exec("detach database src")
	tx, e := a.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var allowed bool
	if tx.QueryRow("select pending=1 and initialized=0 from security,meta").Scan(&allowed) != nil || !allowed {
		return hp.Invalid
	}
	for _, table := range []string{"records", "groups", "keys", "publications", "security", "signing_identity", "meta"} {
		if _, e = tx.Exec("delete from main." + table); e != nil {
			return e
		}
	}
	for _, table := range []string{"groups", "records", "keys", "publications", "security", "signing_identity", "meta"} {
		if _, e = tx.Exec("insert into main." + table + " select * from src." + table); e != nil {
			return e
		}
	}
	if _, e = tx.Exec("update meta set paused=1,restored=1,initialized=1"); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	a.sign = candidate.sign
	return nil
}

func (auth *Auth) uploadRestore(a *App, w http.ResponseWriter, r *http.Request) {
	auth.Lock()
	defer auth.Unlock()
	now := time.Now()
	if !auth.canRestore || auth.tokenHash == "" || !now.Before(auth.deadline) || !auth.allow(now) || digest([]byte(r.Header.Get("X-Setup-Token"))) != auth.tokenHash {
		w.WriteHeader(403)
		return
	}
	var password string
	if json.Unmarshal([]byte(r.Header.Get("X-Backup-Password")), &password) != nil || strings.TrimSpace(password) == "" {
		w.WriteHeader(400)
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, backupMax+(1<<20)))
	if e != nil || a.restore(data, password) != nil {
		http.Error(w, "Invalid backup or password", 400)
		return
	}
	if a.db.QueryRow("select username,credential from security").Scan(&auth.user, &auth.hash) != nil {
		w.WriteHeader(500)
		return
	}
	auth.tokenHash = ""
	auth.canRestore = false
	auth.attempts = nil
	if a.ready != nil {
		close(a.ready)
	}
	w.WriteHeader(204)
}

func (a *App) backupStatus() string {
	if !a.cfg.S3.Enabled || !a.cfg.S3.Backup {
		return "Disabled"
	}
	if a.uploadFailed.Load() {
		return "Check S3 access and backup privacy"
	}
	if ms := a.lastUpload.Load(); ms != 0 {
		return time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}
	return "No upload recorded this session"
}
