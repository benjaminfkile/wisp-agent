package control

import (
	"net/http"
	"strings"
	"testing"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

// TestPanelIndexServed proves the embedded browser control panel is served as an
// SPA under the same token-prefixed path as the API: a GET of the panel root
// returns 200 with an HTML document.
func TestPanelIndexServed(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})

	// The panel mounts at the token prefix root ("/<token>/").
	resp, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("panel index status = %d, body=%s", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("panel index Content-Type = %q, want text/html", ct)
	}
	body := strings.ToLower(string(data))
	if !strings.Contains(body, "<html") || !strings.Contains(body, "<div id=\"root\"") {
		t.Fatalf("panel index is not the SPA HTML shell: %s", data)
	}
}

// TestPanelSPAFallback confirms an unknown, non-/api GET path falls back to the
// SPA index (client-side routing) rather than 404ing.
func TestPanelSPAFallback(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})

	resp, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/some/client/route", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SPA fallback status = %d, body=%s", resp.StatusCode, data)
	}
	if !strings.Contains(strings.ToLower(string(data)), "<html") {
		t.Fatalf("SPA fallback did not serve index.html: %s", data)
	}
}

// TestPanelDoesNotShadowAPI confirms the SPA fallback never masks the API surface:
// an unknown /api path under the token prefix is a 404, not index.html.
func TestPanelDoesNotShadowAPI(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})

	resp, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/api/does-not-exist", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown /api path = %d, want 404 (not SPA index): %s", resp.StatusCode, data)
	}
	if strings.Contains(strings.ToLower(string(data)), "<html") {
		t.Fatalf("unknown /api path served the SPA HTML shell: %s", data)
	}
}
