package hp

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFileLimit(t *testing.T) {
	if dir := os.Getenv("HP_TEST_LIMIT"); dir != "" {
		signal.Ignore(syscall.SIGXFSZ)
		if syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 4096, Max: 4096}) != nil {
			os.Exit(2)
		}
		if Replace(filepath.Join(dir, "hosts"), make([]byte, 8192), 0640) == nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "hosts")
	old := []byte(Empty)
	if Replace(f, old, 0640) != nil {
		t.Fatal("setup")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFileLimit$")
	cmd.Env = append(os.Environ(), "HP_TEST_LIMIT="+dir)
	if cmd.Run() != nil || !Same(f, old) {
		t.Fatal("old file not preserved")
	}
	list, _ := os.ReadDir(dir)
	if len(list) != 1 {
		t.Fatal("temp leak")
	}
}

func TestConcurrentReplace(t *testing.T) {
	f := filepath.Join(t.TempDir(), "hosts")
	a, b := bytes.Repeat([]byte("a"), 65536), bytes.Repeat([]byte("b"), 65536)
	if Replace(f, a, 0640) != nil {
		t.Fatal("setup")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 250 {
			buf, e := os.ReadFile(f)
			if e != nil || !bytes.Equal(a, buf) && !bytes.Equal(b, buf) {
				t.Error("partial read")
				return
			}
		}
	}()
	for range 25 {
		for _, v := range [][]byte{b, a} {
			if Replace(f, v, 0640) != nil {
				t.Fatal("write")
			}
		}
	}
	<-done
}
