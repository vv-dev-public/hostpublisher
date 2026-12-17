#!/bin/bash
set -eu
cd "$(dirname "$0")"
ctx=$(mktemp -d)
trap 'rm -f "$ctx/app" "$ctx/ca.crt" "$ctx/Dockerfile"; rmdir "$ctx"' EXIT
cat /usr/share/ca-certificates/mozilla/*.crt > "$ctx/ca.crt"
if [ "$#" -eq 0 ]; then set -- client server; fi
for app in "$@"; do
 case "$app" in server|client) ;; *) exit 2;; esac
 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$ctx/app" "./$app"
 cp "$app/Dockerfile" "$ctx/"
 docker build --platform linux/amd64 -t "hostpublisher-$app:1.1.1-dev" "$ctx"
done
