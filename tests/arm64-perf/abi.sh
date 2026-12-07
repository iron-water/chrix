#!/bin/sh
# Diagnostic ONLY: no project, test, preseed or edited GOROOT. Time just the implicated compiler action.
set -eu
dir=/run/chrix-abi
mkdir "$dir" "$dir/home" "$dir/empty" "$dir/cache"
cd "$dir/empty"
export HOME="$dir/home" GOCACHE="$dir/cache" GOMAXPROCS=1 GOFLAGS=-p=1 GOPROXY=off GOTOOLCHAIN=local GOWORK=off LC_ALL=C
test -z "$(ls -A "$GOCACHE")"
go env -json GOVERSION GOARCH GOROOT CGO_ENABLED GOCACHE >"$dir/env"
rc=0; go build -x -debug-trace="$dir/trace" -gcflags="internal/abi=-bench=$dir/bench" internal/abi 2>"$dir/build.x" || rc=$?
printf '%s\n' "$rc" >"$dir/exit"; exit "$rc"
