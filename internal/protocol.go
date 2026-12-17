package hp

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const Empty = "# hostpublisher: empty\n"
const Max = 1 << 20
const Limit = 2 << 20

var Path = regexp.MustCompile("^/[a-f0-9]{32}([a-f0-9]{32})?/hosts$")
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var Invalid = errors.New("invalid input")

func Key(s string) ([]byte, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return nil, Invalid
	}
	return b, nil
}

func Name(s string) (string, error) {
	for _, c := range s {
		if c > 127 {
			return "", Invalid
		}
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 {
		return "", Invalid
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return "", Invalid
		}
		if strings.HasPrefix(l, "xn--") {
			a, e := idna.Lookup.ToASCII(l)
			if e != nil || a != l {
				return "", Invalid
			}
		}
	}
	return s, nil
}

func IP(s string) (string, string, error) {
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" {
		return "", "", Invalid
	}
	t := "AAAA"
	if a.Is4() {
		t = "A"
	}
	return a.String(), t, nil
}

func Valid(b []byte) bool {
	if len(b) == 0 || len(b) > Max || b[len(b)-1] != '\n' {
		return false
	}
	if !utf8.Valid(b) || bytes.ContainsAny(b, "\x00\r") {
		return false
	}
	prev := ""
	for line := range strings.SplitSeq(string(b[:len(b)-1]), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		ip, name, _ := strings.Cut(line, " ")
		a, t, e := IP(ip)
		n, err := Name(name)
		k := n + "\x00" + t
		if err != nil || e != nil || a != ip || n != name || k <= prev {
			return false
		}
		prev = k
	}
	return true
}

func Seal(b []byte, path string, key []byte, sign ed25519.PrivateKey) ([]byte, error) {
	return SealAt(b, path, key, sign, time.Now().UnixMilli())
}

func Timestamp(v int64) bool { return v >= 1000000000000 && v <= 9999999999999 }

func SealAt(b []byte, path string, key []byte, sign ed25519.PrivateKey, ms int64) ([]byte, error) {
	if !Timestamp(ms) || !Valid(b) || Manual(b) || !Path.MatchString(path) || len(key) != 32 || len(sign) != 64 {
		return nil, Invalid
	}
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, 6)
	w.Name = "hosts-" + strconv.FormatInt(ms, 10)
	if _, e := w.Write(b); e != nil {
		return nil, e
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	nonce := make([]byte, 12)
	rand.Read(nonce)
	return pack(z.Bytes(), path, key, sign, nonce)
}

func gcm(key []byte) cipher.AEAD { a, _ := aes.NewCipher(key); g, _ := cipher.NewGCM(a); return g }

func pack(z []byte, path string, key []byte, sign ed25519.PrivateKey, nonce []byte) ([]byte, error) {
	if len(z) > Limit-99 {
		return nil, Invalid
	}
	h := binary.BigEndian.AppendUint32([]byte{'H', 'P', 1}, uint32(len(z)))
	aad := append(bytes.Clone(h), path...)
	out := gcm(key).Seal(append(h, nonce...), nonce, z, aad)
	return append(out, ed25519.Sign(sign, append(aad, out[7:]...))...), nil
}

func Verify(obj []byte, path string, pub ed25519.PublicKey) bool {
	if !Path.MatchString(path) || len(pub) != 32 || len(obj) < 99 || len(obj) > Limit || string(obj[:3]) != "HP\x01" || int(binary.BigEndian.Uint32(obj[3:7])) != len(obj)-99 {
		return false
	}
	end := len(obj) - 64
	aad := append(bytes.Clone(obj[:7]), path...)
	return ed25519.Verify(pub, append(aad, obj[7:end]...), obj[end:])
}

func Open(obj []byte, path string, key []byte, pub ed25519.PublicKey) ([]byte, error) {
	b, _, err := Decode(obj, path, key, pub)
	return b, err
}

func Decode(obj []byte, path string, key []byte, pub ed25519.PublicKey) ([]byte, int64, error) {
	if len(key) != 32 || !Verify(obj, path, pub) {
		return nil, 0, Invalid
	}
	end := len(obj) - 64
	aad := append(bytes.Clone(obj[:7]), path...)
	z, e := gcm(key).Open(nil, obj[7:19], obj[19:end], aad)
	if e != nil {
		return nil, 0, Invalid
	}
	r := bytes.NewReader(z)
	gz, e := gzip.NewReader(r)
	if e != nil {
		return nil, 0, Invalid
	}
	defer gz.Close()
	gz.Multistream(false)
	b, e := io.ReadAll(io.LimitReader(gz, Max+1))
	if e != nil || r.Len() != 0 || !Valid(b) {
		return nil, 0, Invalid
	}
	if len(gz.Name) != 19 || !strings.HasPrefix(gz.Name, "hosts-") || z[3] != 8 || !gz.ModTime.IsZero() {
		return nil, 0, Invalid
	}
	ms, err := strconv.ParseInt(gz.Name[6:], 10, 64)
	if err != nil || !Timestamp(ms) || Manual(b) {
		return nil, 0, Invalid
	}
	return b, ms, nil
}

// Manual is a local-only directive, including variants with trailing whitespace.
func Manual(b []byte) bool {
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return strings.TrimSpace(string(line)) == "# hostpublisher: manual"
}
