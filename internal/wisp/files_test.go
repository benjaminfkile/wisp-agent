package wisp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestGetFileUsesContractToken asserts GetFile targets GET /contracts/{id}/files
// with the requested path in the query string, authenticates with the
// per-contract token, and hands back the body OPEN so the caller can stream
// it. Content-Length maps to Size + SizeKnown so the manager can hint size.
func TestGetFileUsesContractToken(t *testing.T) {
	var gotMethod, gotAuth, gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetFile(context.Background(), "c1", "ct1", "/etc/hostname")
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	defer resp.Body.Close()

	if gotMethod != http.MethodGet {
		t.Fatalf("method = %q, want GET", gotMethod)
	}
	if gotPath != "/contracts/c1/files" {
		t.Fatalf("path = %q, want /contracts/c1/files", gotPath)
	}
	if gotQuery != "path=%2Fetc%2Fhostname" {
		t.Fatalf("query = %q, want path=%%2Fetc%%2Fhostname", gotQuery)
	}
	if gotAuth != "Bearer ct1" {
		t.Fatalf("Authorization = %q, want Bearer ct1 (per-contract token)", gotAuth)
	}
	if !resp.SizeKnown || resp.Size != 4 {
		t.Fatalf("SizeKnown=%v Size=%d, want true/4 from Content-Length", resp.SizeKnown, resp.Size)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "body" {
		t.Fatalf("body = %q", string(body))
	}
}

// TestGetFileFallsBackToAppToken asserts an empty contract token falls back
// to the app token, matching wisp's per-contract-GET auth rule (either the
// contract token or the app token authorizes the call).
func TestGetFileFallsBackToAppToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetFile(context.Background(), "c1", "", "/f")
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	defer resp.Body.Close()
	if gotAuth != "Bearer app-token" {
		t.Fatalf("Authorization = %q, want Bearer app-token (fallback when contract token empty)", gotAuth)
	}
}

// TestGetFileNotFoundReturnsAPIError404 asserts a wisp 404 (missing file /
// directory / symlink) surfaces as an *APIError with status 404 so the
// bridge can map it to the tunnel not_found code.
func TestGetFileNotFoundReturnsAPIError404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"no such file"}`, http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.GetFile(context.Background(), "c1", "ct1", "/nope")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *APIError, got %v", err)
	}
	if apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", apiErr.StatusCode)
	}
	if !strings.Contains(apiErr.Error(), "no such file") {
		t.Fatalf("apiErr = %q, want wisp error message", apiErr.Error())
	}
}

// TestGetFilePayloadTooLargeReturnsAPIError413 asserts a wisp 413 (file
// exceeds the download cap) surfaces as an *APIError with status 413 so the
// bridge can map it to the tunnel file_too_large code.
func TestGetFilePayloadTooLargeReturnsAPIError413(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"file exceeds cap"}`, http.StatusRequestEntityTooLarge)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.GetFile(context.Background(), "c1", "ct1", "/big")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *APIError, got %v", err)
	}
	if apiErr.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", apiErr.StatusCode)
	}
}

// TestGetFileUnknownSizeLeavesSizeKnownFalse asserts a chunked response with
// no Content-Length leaves SizeKnown = false, so the bridge omits the size
// hint from file.opened rather than reporting an authoritative value it does
// not have.
func TestGetFileUnknownSizeLeavesSizeKnownFalse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Explicitly avoid setting Content-Length; Go's httptest may still
		// fill it in for small buffered writes, so use a Flusher to force
		// chunked transfer encoding.
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("no flusher")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hi"))
		fl.Flush()
		_, _ = w.Write([]byte("there"))
		fl.Flush()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetFile(context.Background(), "c1", "ct1", "/stream")
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	defer resp.Body.Close()
	if resp.SizeKnown {
		t.Fatalf("SizeKnown = true; a chunked response without Content-Length must leave SizeKnown false")
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hithere" {
		t.Fatalf("body = %q", string(body))
	}
}
