package manager

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRESTBase(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"ws agent tunnel", "ws://example.com/agent", "http://example.com", false},
		{"wss agent tunnel", "wss://example.com/agent", "https://example.com", false},
		{"wss with port and path", "wss://mgr.example.com:8443/agent", "https://mgr.example.com:8443", false},
		{"http base", "http://127.0.0.1:9000", "http://127.0.0.1:9000", false},
		{"https base with trailing path", "https://example.com/base/agent", "https://example.com", false},
		{"empty", "", "", true},
		{"bad scheme", "ftp://example.com", "", true},
		{"no host", "http://", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := RESTBase(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("RESTBase(%q) = %q, want error", c.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("RESTBase(%q) unexpected error: %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("RESTBase(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestRegisterHostSuccess(t *testing.T) {
	const apiKey = "super-secret-api-key"
	var gotAuth, gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"host-123","agent_token":"agent-token-xyz"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.Client())
	res, err := c.RegisterHost(context.Background(), srv.URL, apiKey, RegisterRequest{Name: "box", Label: "prod"})
	if err != nil {
		t.Fatalf("RegisterHost: %v", err)
	}
	if res.HostID != "host-123" {
		t.Fatalf("HostID = %q, want host-123", res.HostID)
	}
	if res.AgentToken != "agent-token-xyz" {
		t.Fatalf("AgentToken = %q, want agent-token-xyz", res.AgentToken)
	}
	if gotAuth != "Bearer "+apiKey {
		t.Fatalf("Authorization = %q, want bearer api key", gotAuth)
	}
	if gotPath != "/v1/hosts" {
		t.Fatalf("path = %q, want /v1/hosts", gotPath)
	}
	if gotBody["name"] != "box" || gotBody["label"] != "prod" {
		t.Fatalf("body = %v, want name=box label=prod", gotBody)
	}
	// The API key must never travel in the request body.
	if strings.Contains(strings.Join(mapKeys(gotBody), ","), "apiKey") {
		t.Fatalf("request body leaked apiKey field: %v", gotBody)
	}
}

func TestRegisterHostHostIDAlias(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"host_id":"h-9","agent_token":"tok"}`))
	}))
	defer srv.Close()

	res, err := NewClient(srv.Client()).RegisterHost(context.Background(), srv.URL, "k", RegisterRequest{})
	if err != nil {
		t.Fatalf("RegisterHost: %v", err)
	}
	if res.HostID != "h-9" {
		t.Fatalf("HostID = %q, want h-9 (from host_id alias)", res.HostID)
	}
}

func TestRegisterHostErrorPropagatesStatusNotKey(t *testing.T) {
	const apiKey = "leaky-key"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	}))
	defer srv.Close()

	_, err := NewClient(srv.Client()).RegisterHost(context.Background(), srv.URL, apiKey, RegisterRequest{})
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid api key") {
		t.Fatalf("error = %q, want status + manager message", err.Error())
	}
	if strings.Contains(err.Error(), apiKey) {
		t.Fatalf("error leaked the API key: %q", err.Error())
	}
}

func TestRegisterHostMissingToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"h-1"}`))
	}))
	defer srv.Close()

	_, err := NewClient(srv.Client()).RegisterHost(context.Background(), srv.URL, "k", RegisterRequest{})
	if err == nil {
		t.Fatal("expected error when response omits agent token")
	}
}

func mapKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

func TestTunnelURL(t *testing.T) {
	cases := []struct {
		name, in, want string
		wantErr        bool
	}{
		{"http base", "http://example.com", "ws://example.com/agent", false},
		{"https base", "https://example.com", "wss://example.com/agent", false},
		{"http base with port", "http://127.0.0.1:8090", "ws://127.0.0.1:8090/agent", false},
		{"ws agent tunnel passthrough", "ws://example.com/agent", "ws://example.com/agent", false},
		{"wss with port and path", "wss://mgr.example.com:8443/agent", "wss://mgr.example.com:8443/agent", false},
		{"empty", "", "", true},
		{"bad scheme", "ftp://example.com", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := TunnelURL(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("TunnelURL(%q): want error, got %q", c.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("TunnelURL(%q): %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("TunnelURL(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
