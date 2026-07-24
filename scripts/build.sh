#!/usr/bin/env sh
# Build the wisp-agent: first the browser control panel (Vite/React → web/dist),
# then the Go binary that embeds it via //go:embed.
#
# Runs cleanly on node:20-slim (no node-gyp / native toolchain required) and Go
# 1.22+. Run from the repo root: `sh scripts/build.sh` or `make build`.
set -eu

cd "$(dirname "$0")/.."

echo ">> building control panel (web/)"
npm --prefix web ci
npm --prefix web run build

echo ">> building wisp-agent binary (embeds web/dist)"
go build ./...

echo ">> done"
