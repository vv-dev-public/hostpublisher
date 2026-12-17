package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentityInitAndLoss(t *testing.T) {
	dir := t.TempDir()
	a := mockApp(dir, "")
	if a.open(false) == nil {
		t.Fatal("missing volume initialized")
	}
	must(t, a.open(true))
	seed := a.sign.Seed()
	pub := verificationKey(a.sign)
	f, e := os.Stat(filepath.Join(dir, "hp.db"))
	must(t, e)
	if f.Mode().Perm() != 0600 {
		t.Fatal("database mode")
	}
	must(t, a.db.Close())
	if a.open(true) == nil {
		t.Fatal("overwrote database")
	}
	must(t, a.open(false))
	if verificationKey(a.sign) != pub {
		t.Fatal("identity changed")
	}
	must(t, a.db.Close())
	other := mockApp(t.TempDir(), "")
	must(t, other.open(true))
	defer other.db.Close()
	if bytes.Equal(other.sign.Seed(), seed) {
		t.Fatal("shared seed")
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "hp.db"))
	must(t, err)
	_, err = db.Exec("update keys set psk=?, checksum=? where path=(select min(path) from keys)", seed, digest(seed))
	must(t, err)
	must(t, db.Close())
	if !errors.Is(a.open(false), errSharedKey) {
		t.Fatal("reused signing key")
	}
	for _, statement := range []string{
		"UPDATE signing_identity SET seed=randomblob(32)",
		"UPDATE signing_identity SET fingerprint=randomblob(32)",
		"PRAGMA ignore_check_constraints=ON; UPDATE signing_identity SET seed=x'01'",
		"DELETE FROM signing_identity",
		"DROP TABLE signing_identity",
	} {
		b := mockApp(t.TempDir(), "")
		must(t, b.open(true))

		_, e := b.db.Exec(statement)
		must(t, e)
		must(t, b.db.Close())
		if b.open(false) == nil {
			t.Fatal("silently repaired database", statement)
		}
	}
}

func TestVerificationKey(t *testing.T) {
	a, b := fixture(t)
	must(t, a.save(0, b, "edit"))
	identity := verificationKey(a.sign)
	pub := a.sign.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(pub)
	if base64.StdEncoding.EncodeToString(pub) != identity.PublicKey ||
		strings.ToLower(strings.ReplaceAll(identity.Fingerprint, ":", "")) != hex.EncodeToString(digest[:]) {
		t.Fatal("wrong public key or fingerprint")
	}
}
