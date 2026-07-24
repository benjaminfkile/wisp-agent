// Package web embeds the built browser control panel (the Vite/React SPA under
// web/dist) so the agent binary can serve it from the loopback control server
// without any external files at runtime.
//
// A placeholder web/dist/index.html is committed so `go build` succeeds before a
// frontend build has run; `npm --prefix web run build` (or scripts/build.sh)
// overwrites web/dist with the real bundle, which then gets embedded on the next
// `go build`.
package web

import "embed"

// Dist is the embedded web/dist directory (index.html plus hashed assets). Use
// fs.Sub(Dist, "dist") to get a filesystem rooted at the build output.
//
//go:embed all:dist
var Dist embed.FS
