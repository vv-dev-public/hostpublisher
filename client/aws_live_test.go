package main

import (
	"os"
	"path/filepath"
	"testing"

	hp "hostpublisher/internal"
)

// Invoked by the server integration test with a generated client.yaml only.
// Reuse the state directory across processes to check the published update.
func TestLiveS3Client(t *testing.T) {
	dir := os.Getenv("HP_LIVE_S3_CLIENT_DIR")
	if dir == "" {
		t.Skip("requires server integration fixture")
	}
	c := Client{http: hp.HTTP(), file: filepath.Join(dir, "hosts")}
	if c.load(filepath.Join(dir, "client.yaml")) != nil {
		t.Fatal("invalid client config")
	}
	if _, e := c.configureDNS(); e != nil {
		t.Fatal("invalid DNS settings")
	}
	if len(c.Fallback) > 0 {
		t.Fatal("expected direct download only")
	}
	status, e := c.sync()
	if e != nil || status != "primary" {
		t.Fatal("direct S3 sync failed")
	}
}
