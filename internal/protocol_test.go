package hp

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

const path = "/00000000000000000000000000000000/hosts"

func zip(b []byte, l int) []byte {
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, l)
	w.Name = "hosts-1797379200123"
	w.Write(b)
	w.Close()
	return z.Bytes()
}

func TestVector(t *testing.T) {
	key := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	encode := func(z []byte) []byte { b, _ := pack(z, path, key, priv, make([]byte, 12)); return b }
	read := func(b []byte) bool { _, e := Open(b, path, key, pub); return e == nil }
	z := zip([]byte(Empty), 6)
	o := encode(z)
	for _, name := range []string{"", "hosts-123", "hosts-179737920012x", "other-1797379200123"} {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Name = name
		w.Write([]byte(Empty))
		w.Close()
		if read(encode(buf.Bytes())) {
			t.Fatal("invalid timestamp accepted")
		}
	}
	if hex.EncodeToString(o) != "48500100000043000000000000000000000000d12c48354d606b6e07b1adbcc987ee3543573afd04911346e192c4bc460667d815829e066462acb188c4976c6abe64bf8a6ce34865b97b306183e25c27ca2808d0c48f106bdd7d073a2c7102233c48d1e0798f805a2a0f4f1083def4179de8f94aa5a975ff8d40195f96c233e131fbec48322f4fde5ecbc7a8d7b417985c1f3dae1e2eeb875e0d9064fca9aa0989d503dccf0d" || !read(o) {
		t.Fatalf("%x", o)
	}
	for _, v := range [][]byte{append(bytes.Clone(z), 0), append(bytes.Clone(z), z...), z[:len(z)-1]} {
		if read(encode(v)) {
			t.Fatal("stream")
		}
	}
	z[len(z)-8] ^= 1
	if read(encode(z)) {
		t.Fatal("crc")
	}
	if _, e := Open(o, strings.Replace(path, "0", "1", 1), key, pub); e == nil {
		t.Fatal("path")
	}
	if _, e := Open(o, path, make([]byte, 32), ed25519.PublicKey(key)); e == nil {
		t.Fatal("pub")
	}
	if _, e := Open(o, path, priv[:32], pub); e == nil {
		t.Fatal("key")
	}
	o[len(o)-65] ^= 1
	if read(o) || read(o[:len(o)-1]) {
		t.Fatal("signature")
	}
	copy(o[len(o)-64:], ed25519.Sign(priv, append(append(bytes.Clone(o[:7]), path...), o[7:len(o)-64]...)))
	if read(o) {
		t.Fatal("tag")
	}
	for _, s := range []string{"", " \n", "<html>", "# bad\r\n", "# bad\x00\n", "#\xff\n", "1.2.3.4 a_b\n", "1.2.3.4 a\n1.2.3.5 a\n", "fe80::1%eth0 a\n"} {
		if read(encode(zip([]byte(s), 6))) {
			t.Fatal("invalid")
		}
	}
	if !Valid([]byte("192.0.2.1 a.test\n2001:db8::1 a.test\n")) {
		t.Fatal("dual")
	}
	for _, n := range []int{63, 64, 253, 254} {
		s := strings.Repeat("a", n)
		if n > 64 {
			s = strings.Repeat(strings.Repeat("a", 63)+".", 3) + s[192:]
		}
		_, e := Name(s)
		if (e == nil) != (n == 63 || n == 253) {
			t.Fatal(n)
		}
	}
}

func TestBoundary(t *testing.T) {
	var b bytes.Buffer
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 16384 {
		fmt.Fprintf(&b, "192.0.2.1 %05d%016x%016x%013x.hp\n", i, r.Uint64(), r.Uint64(), r.Uint64()>>12)
	}
	if b.Len() != Max {
		t.Fatal(b.Len())
	}
	k := make([]byte, 32)
	p := ed25519.NewKeyFromSeed(k)
	for _, s := range [][]byte{b.Bytes(), append(bytes.Clone(b.Bytes()[:Max-1]), 'a', '\n')} {
		obj, _ := pack(zip(s, 6), path, k, p, make([]byte, 12))
		_, e := Open(obj, path, k, p.Public().(ed25519.PublicKey))
		if (e == nil) != (len(s) == Max) {
			t.Fatal("limit")
		}
	}
}

func TestLevels(t *testing.T) {
	var b bytes.Buffer
	for i := range 100 {
		fmt.Fprintf(&b, "192.0.2.%d node%03d.hp.test\n", i, i)
	}
	for _, l := range []int{6, 9} {
		start := time.Now()
		var z []byte
		for range 100 {
			z = zip(b.Bytes(), l)
		}
		t.Log(l, b.Len(), len(z), time.Since(start)/100)
	}
}

func TestLongSubscriptionPath(t *testing.T) {
	for _, n := range []int{31, 32, 33, 63, 64, 65} {
		p := "/" + strings.Repeat("a", n) + "/hosts"
		if Path.MatchString(p) != (n == 32 || n == 64) {
			t.Fatal(n)
		}
	}
	key := make([]byte, 32)
	sign := ed25519.NewKeyFromSeed(key)
	pub := sign.Public().(ed25519.PublicKey)
	prefix := "/" + strings.Repeat("e", 32)
	full := prefix + strings.Repeat("f", 32) + "/hosts"
	obj, err := Seal([]byte(Empty), full, key, sign)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{full, prefix + "/hosts", prefix + strings.Repeat("0", 32) + "/hosts"} {
		_, err := Open(obj, p, key, pub)
		if (err == nil) != (p == full) {
			t.Fatal("path binding")
		}
	}
}

func TestCompatibility(t *testing.T) {
	for _, v := range []string{"1.1.0", "1.1.111"} {
		if !Compatible(v) {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"", "1.1", "1.1.0.1", "1.1.01", "1.1.-1", "1.2.0", "2.1.0", "1.10.3"} {
		if Compatible(v) {
			t.Fatal(v)
		}
	}
}

func TestRemoteManualMarker(t *testing.T) {
	k := make([]byte, 32)
	p := ed25519.NewKeyFromSeed(k)
	for _, b := range []string{"# hostpublisher: manual\n", "# hostpublisher: manual  \n"} {
		obj, e := pack(zip([]byte(b), 6), path, k, p, make([]byte, 12))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Open(obj, path, k, ed25519.PublicKey(p[32:])); e == nil {
			t.Fatal("network takeover")
		}
	}
}
