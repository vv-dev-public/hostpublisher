package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const testPass = "example-only-secret-123"

func TestBackupRestore(t *testing.T) {
	a, b := fixture(t)
	a.cfg.Backup.Password = testPass
	_, e := a.db.Exec("update security set username='admin',pending=0,credential=randomblob(64);update meta set initialized=1")
	must(t, e)
	must(t, a.save(0, b, "edit"))
	must(t, a.backupDB(a.db, false))
	files, _ := filepath.Glob(a.dir + "/backups/*.enc")
	if len(files) != 1 {
		t.Fatal("backup")
	}
	data, e := os.ReadFile(files[0])
	must(t, e)
	next, _ := fixture(t)
	for _, d := range [][]byte{data[:20], data[:len(data)-1], append(bytes.Clone(data), 1)} {
		if next.restore(d, testPass) == nil {
			t.Fatal("damaged")
		}
	}
	if next.restore(data, testPass+"x") == nil {
		t.Fatal("password")
	}
	must(t, next.restore(data, testPass))
	st, e := next.state()
	must(t, e)
	if !st.Restored || !st.Paused || !a.sign.Equal(next.sign) || !bytes.Equal(testKey(t, a, allID), testKey(t, next, allID)) {
		t.Fatal("identity or pause")
	}
	must(t, next.save(st.Revision, st.Backup, "startup"))
	if len(*next.live.Load()) != 0 {
		t.Fatal("published early")
	}
	must(t, next.save(st.Revision, st.Backup, "confirm"))
	for path, v := range *a.live.Load() {
		if n := (*next.live.Load())[path]; n == nil || bytes.Equal(n, v) {
			t.Fatal("not republished")
		}
	}
	if next.restore(data, testPass) == nil {
		t.Fatal("online restore")
	}
}

func TestBackupVector(t *testing.T) {
	b, e := encryptBackup([]byte("SQLite fixture"), testPass, make([]byte, 28))
	must(t, e)
	if digest(b) != "afe6db62ac70ff8ee3d503bfa59938c7b81f3203476d8f1538682866701f93b2" {
		t.Fatal(digest(b))
	}
	var names []string
	for i := range 9 {
		names = append(names, fmt.Sprintf("db-backup-%d-%032x.db.gz.enc", 1700000000000+i, i))
	}
	if d := expired(names, 1700000000010); len(d) != 4 || d[0] != names[1] {
		t.Fatal(d)
	}
}

func TestSchema4(t *testing.T) {
	a := &App{dir: t.TempDir()}
	db, e := sql.Open("sqlite", a.dir+"/hp.db")
	must(t, e)
	_, e = db.Exec(schema + strings.Replace(securitySchema, " pending INTEGER", " psk blob not null check(length(psk)=32),checksum text not null, pending INTEGER", 1) + "insert into security(id,psk,checksum) values(1,randomblob(32),'fixture')")
	must(t, e)
	tx, e := db.Begin()
	must(t, e)
	k := newKey()
	_, e = tx.Exec("update security set psk=?,checksum=?", k, digest(k))
	must(t, e)
	must(t, createIdentity(tx))
	for _, g := range systemGroups() {
		_, e = tx.Exec("insert into groups values(?,?,?)", g.ID, g.Name, g.Path)
		must(t, e)
	}
	_, e = tx.Exec("pragma user_version=4")
	must(t, e)
	must(t, tx.Commit())
	must(t, db.Close())
	if a.open(false) == nil {
		t.Fatal("no backup password")
	}
	a.cfg.Backup.Password = testPass
	// Force a DDL conflict after ALTER TABLE. The legacy DB must still open as v4.
	db, e = sql.Open("sqlite", a.dir+"/hp.db")
	must(t, e)
	_, e = db.Exec("create table grouped(blocker integer)")
	must(t, e)
	must(t, db.Close())
	if a.open(false) == nil {
		t.Fatal("migration should roll back")
	}
	db, e = sql.Open("sqlite", a.dir+"/hp.db")
	must(t, e)
	var v int
	var actual []byte
	must(t, db.QueryRow("pragma user_version").Scan(&v))
	must(t, db.QueryRow("select psk from security").Scan(&actual))
	if v != 4 || !bytes.Equal(k, actual) {
		t.Fatal("partial migration")
	}
	_, e = db.Exec("drop table grouped")
	must(t, e)
	must(t, db.Close())
	must(t, a.open(false))
	defer a.db.Close()
	files, _ := filepath.Glob(a.dir + "/backups/pre-upgrade-*.enc")
	if len(files) != 2 {
		t.Fatal("no pre-upgrade backup")
	}
}

func TestBackupFailure(t *testing.T) {
	a, _ := fixture(t)
	a.cfg.Backup.Password = testPass
	must(t, os.WriteFile(a.dir+"/backups", []byte("blocked"), 0600))
	if a.backupDB(a.db, false) == nil {
		t.Fatal("ignored local failure")
	}
	if a.lastBackup.Load() != 0 {
		t.Fatal("reported false success")
	}
}

func TestBackupFileLimit(t *testing.T) {
	if dir := os.Getenv("HP_BACKUP_LIMIT"); dir != "" {
		a := &App{dir: dir}
		a.cfg.Backup.Password = testPass
		must(t, a.open(false))
		defer a.db.Close()
		signal.Ignore(syscall.SIGXFSZ)
		must(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 128, Max: 128}))
		if a.backupDB(a.db, false) == nil {
			t.Fatal("write should fail")
		}
		return
	}
	a, b := fixture(t)
	a.cfg.Backup.Password = testPass
	must(t, a.save(0, b, "edit"))
	must(t, a.backupDB(a.db, false))
	must(t, a.db.Close())
	files, e := filepath.Glob(a.dir + "/backups/*.enc")
	must(t, e)
	previous, e := os.ReadFile(files[0])
	must(t, e)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBackupFileLimit$")
	cmd.Env = append(os.Environ(), "HP_BACKUP_LIMIT="+a.dir)
	must(t, cmd.Run())
	list, e := os.ReadDir(a.dir + "/backups")
	must(t, e)
	retained, e := os.ReadFile(files[0])
	must(t, e)
	if len(list) != 1 || !bytes.Equal(retained, previous) {
		t.Fatal("backup damaged")
	}
	must(t, a.open(false))
}
