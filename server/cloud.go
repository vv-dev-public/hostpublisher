package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscred "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	hp "hostpublisher/internal"
)

func (a *App) configureCloud() {
	c := a.cfg.S3
	if !c.Enabled {
		return
	}
	a.bucket = s3.New(s3.Options{BaseEndpoint: aws.String(c.Endpoint), Region: c.Region, Credentials: awscred.NewStaticCredentialsProvider(c.Access, c.Secret, ""), HTTPClient: a.http, UsePathStyle: true, RetryMaxAttempts: 1})
}

func (a *App) put(key string, data []byte) error {
	_, e := a.bucket.PutObject(context.Background(), &s3.PutObjectInput{Bucket: &a.cfg.S3.Bucket, Key: &key, Body: bytes.NewReader(data), ContentType: aws.String("application/octet-stream")})
	return e
}

func (a *App) remove(key string) error {
	_, e := a.bucket.DeleteObject(context.Background(), &s3.DeleteObjectInput{Bucket: &a.cfg.S3.Bucket, Key: &key})
	return e
}

func (a *App) matches(p *Publication) bool {
	key := strings.TrimPrefix(p.Path, "/")
	out, e := a.bucket.GetObject(context.Background(), &s3.GetObjectInput{Bucket: &a.cfg.S3.Bucket, Key: &key})
	if e != nil {
		return false
	}
	defer out.Body.Close()
	data, e := io.ReadAll(io.LimitReader(out.Body, hp.Limit+1))
	return e == nil && bytes.Equal(p.Object, data)
}

func (a *App) current(p *Publication) bool {
	var current bool
	return a.db.QueryRow("select target=? and paused=0 and restored=0 from publications,meta where path=?", p.Target, p.Path).Scan(&current) == nil && current
}

func (a *App) syncSource(p *Publication) string {
	key := strings.TrimPrefix(p.Path, "/")
	if p.Object == nil {
		if a.remove(key) != nil {
			return "S3 deletion failed, check manually"
		}
	} else if !a.matches(p) {
		if !a.current(p) {
			return "superseded"
		}
		if a.put(key, p.Object) != nil {
			return "S3 upload failed"
		}
		if !a.matches(p) {
			return "S3 verification failed"
		}
	}
	return ""
}

func (a *App) remoteAllowed() bool {
	var ok bool
	return a.db.QueryRow("select paused=0 and restored=0 from meta").Scan(&ok) == nil && ok
}

func (a *App) uploadBackup(name string) error {
	if !a.remoteAllowed() || !backupName.MatchString(name) {
		return hp.Invalid
	}
	var prefix string
	if a.db.QueryRow("select prefix from meta").Scan(&prefix) != nil || !strings.HasPrefix(prefix, "db-backup-") || !strings.HasSuffix(prefix, "/") || len(prefix) != 43 || !zoneID.MatchString(prefix[10:42]) {
		return hp.Invalid
	}
	probe := prefix + "db-backup-" + random() + ".db.gz.enc"
	if e := a.put(probe, []byte("privacy probe")); e != nil {
		return e
	}
	defer a.remove(probe)
	urls := []string{a.cfg.S3.Public, a.cfg.S3.Endpoint + "/" + a.cfg.S3.Bucket}
	for _, v := range a.cfg.Cloudflare.Entries {
		if a.cfg.Cloudflare.Enabled && v.Origin == "s3" {
			urls = append(urls, v.Base)
		}
	}
	for _, base := range urls {
		resp, e := a.http.Get(base + "/" + probe)
		if e != nil {
			return e
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
			return hp.Invalid
		}
	}
	data, e := os.ReadFile(filepath.Join(a.dir, "backups", name))
	if e != nil {
		return e
	}
	if !a.remoteAllowed() {
		return hp.Invalid
	}
	if e = a.put(prefix+name, data); e != nil {
		return e
	}
	pages := s3.NewListObjectsV2Paginator(a.bucket, &s3.ListObjectsV2Input{Bucket: &a.cfg.S3.Bucket, Prefix: &prefix})
	var names []string
	for pages.HasMorePages() {
		page, e := pages.NextPage(context.Background())
		if e != nil {
			return e
		}
		for _, obj := range page.Contents {
			if obj.Key != nil && strings.HasPrefix(*obj.Key, prefix) {
				names = append(names, strings.TrimPrefix(*obj.Key, prefix))
			}
		}
	}
	for _, v := range expired(names, time.Now().UnixMilli()) {
		if !a.remoteAllowed() {
			return hp.Invalid
		}
		if e = a.remove(prefix + v); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) uploads() {
	var report hp.Reporter
	for name := range a.upload {
		for {
			if a.remoteAllowed() && a.uploadBackup(name) == nil {
				a.lastUpload.Store(time.Now().UnixMilli())
				a.uploadFailed.Store(false)
				report.Result("")
				break
			}
			if a.remoteAllowed() {
				a.uploadFailed.Store(true)
				report.Result("remote backup unavailable or privacy check failed")
			}
			select {
			case name = <-a.upload:
			case <-time.After(5 * time.Minute):
			}
		}
	}
}
