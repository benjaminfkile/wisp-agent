package control

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/benjaminfkile/wisp-agent/web"
)

// panelFS is the embedded Vite build (web/dist), rooted at the dist directory so
// paths are relative to the SPA root (e.g. "index.html", "assets/index-*.js").
var panelFS = mustPanelFS()

func mustPanelFS() fs.FS {
	sub, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		// The embed is compiled in; a failure here is a build-time bug.
		panic("control: sub embedded panel FS: " + err.Error())
	}
	return sub
}

// handlePanel serves the embedded browser control panel as a single-page app,
// mounted under the same token-prefixed path as the /api routes. Requests for a
// real asset (index.html, hashed JS/CSS) return that file; any other GET path
// falls back to index.html so client-side routing works. It never serves the
// panel for /api/* paths — those are handled by the dedicated API routes, and an
// unmatched /api GET is a 404 rather than a silent index.html.
func (s *Server) handlePanel(w http.ResponseWriter, r *http.Request) {
	// Strip the "/<token>/" prefix to get the asset path relative to the SPA root.
	rel := strings.TrimPrefix(r.URL.Path, s.PathPrefix())
	rel = strings.TrimPrefix(rel, "/")

	// Never let the SPA fallback shadow the API surface.
	if rel == "api" || strings.HasPrefix(rel, "api/") {
		http.NotFound(w, r)
		return
	}

	// Root of the panel, or an asset that does not exist on disk (a client-side
	// route): serve index.html. Otherwise serve the requested asset.
	name := rel
	if name == "" {
		name = "index.html"
	} else if _, err := fs.Stat(panelFS, name); err != nil {
		name = "index.html"
	}
	http.ServeFileFS(w, r, panelFS, name)
}
