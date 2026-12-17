package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// This singleton is independent of business snapshots. The fingerprint detects
// accidental seed corruption, including mutations that preserve its length.
const identitySchema = `
CREATE TABLE signing_identity (
 id INTEGER PRIMARY KEY CHECK (id=1),
 seed BLOB NOT NULL CHECK (typeof(seed)='blob' AND length(seed)=32),
 fingerprint BLOB NOT NULL CHECK (typeof(fingerprint)='blob' AND length(fingerprint)=32)
);`

var (
	errIdentity  = errors.New("signing identity missing or damaged; restore the database")
	errSharedKey = errors.New("PSK and signing identity must be independent")
)

type VerificationKey struct {
	PublicKey   string
	Fingerprint string
}

func verificationKey(key ed25519.PrivateKey) VerificationKey {
	pub := key.Public().(ed25519.PublicKey)
	fp := sha256.Sum256(pub)
	return VerificationKey{base64.StdEncoding.EncodeToString(pub), strings.ReplaceAll(fmt.Sprintf("% X", fp[:]), " ", ":")}
}

func createIdentity(tx *sql.Tx) error {
	_, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		return e
	}
	fp := sha256.Sum256(key.Public().(ed25519.PublicKey))
	if _, e := tx.Exec(identitySchema); e != nil {
		return e
	}
	if _, e := tx.Exec("INSERT INTO signing_identity VALUES(1,?,?)", key.Seed(), fp[:]); e != nil {
		return e
	}
	_, e = tx.Exec("PRAGMA user_version=3")
	return e
}

func loadIdentity(tx *sql.Tx) (ed25519.PrivateKey, error) {
	var seed, stored []byte
	if e := tx.QueryRow("SELECT seed,fingerprint FROM signing_identity WHERE id=1 AND (SELECT count(*) FROM signing_identity)=1").Scan(&seed, &stored); e != nil || len(seed) != ed25519.SeedSize {
		return nil, errIdentity
	}
	key := ed25519.NewKeyFromSeed(seed)
	fp := sha256.Sum256(key.Public().(ed25519.PublicKey))
	if subtle.ConstantTimeCompare(fp[:], stored) != 1 {
		return nil, errIdentity
	}
	return key, nil
}
