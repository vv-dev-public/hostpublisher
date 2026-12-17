package hp

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

func Config(file string, v any) error {
	b, e := os.ReadFile(file)
	if e != nil {
		return Invalid
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return Invalid
	}
	return nil
}

func URL(s string, full bool) bool {
	u, e := url.Parse(s)
	if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || s != u.Scheme+"://"+u.Host+u.Path || strings.ContainsAny(s, "%?#\\") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	if _, _, err := IP(u.Hostname()); err != nil {
		if _, err := Name(u.Hostname()); err != nil {
			return false
		}
	}
	if full {
		return Path.MatchString(u.Path)
	}
	return u.Path == ""
}

func HTTP() *http.Client {
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func Fetch(c *http.Client, s string) ([]byte, int, error) {
	req, e := http.NewRequest("GET", s, nil)
	if e != nil {
		return nil, 0, Invalid
	}
	req.Header.Set("Accept-Encoding", "identity")
	res, e := c.Do(req)
	if e != nil {
		return nil, 0, Invalid
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > Limit || res.Header.Get("Content-Type") != "application/octet-stream" || res.Header.Get("Content-Encoding") != "" {
		return nil, res.StatusCode, Invalid
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, Limit+1))
	if e != nil || len(b) > Limit {
		return nil, 0, Invalid
	}
	return b, 200, nil
}

func Same(file string, b []byte) bool {
	same, e := Compare(file, b)
	return e == nil && same
}

func Compare(file string, b []byte) (bool, error) {
	st, e := os.Lstat(file)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil || !st.Mode().IsRegular() {
		return false, Invalid
	}
	f, e := os.Open(file)
	if e != nil {
		return false, e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, int64(len(b)+1)))
	return sha256.Sum256(data) == sha256.Sum256(b), e
}

func Replace(file string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(file)
	f, e := os.CreateTemp(dir, ".hp-"+filepath.Base(file)+"-*")
	if e != nil {
		return e
	}
	temp := f.Name()
	defer func() {
		if temp != "" {
			os.Remove(temp)
		}
	}()
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if st, err := os.Stat(file); err == nil {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if st.ModTime().Equal(info.ModTime()) {
			t := st.ModTime().Add(time.Second)
			if e = os.Chtimes(f.Name(), t, t); e != nil {
				return e
			}
		}
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), file); e != nil {
		return e
	}
	temp = ""
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
