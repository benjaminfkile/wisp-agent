package control

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/benjaminfkile/wisp-agent/internal/agent"
	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/manager"
)

// stubSupervisor records Start/Stop calls and returns a canned state.
type stubSupervisor struct {
	mu     sync.Mutex
	starts int
	stops  int
	state  agent.State
}

func (s *stubSupervisor) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts++
	s.state = agent.State{Status: agent.StatusConnecting}
}

func (s *stubSupervisor) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops++
	s.state = agent.State{Status: agent.StatusDisconnected}
}

func (s *stubSupervisor) State() agent.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *stubSupervisor) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts, s.stops
}

// memStore returns a Store backed by an in-memory save (no filesystem) plus a
// pointer to the last persisted FileConfig so tests can assert what hit "disk".
func memStore(fc config.FileConfig) (*Store, *config.FileConfig) {
	saved := new(config.FileConfig)
	*saved = fc
	store := NewStore(fc, func(next config.FileConfig) error {
		*saved = next
		return nil
	})
	return store, saved
}

// testServer builds a control Server plus a running httptest server. logBuf
// captures every log line so tests can assert no secret is logged.
func testServer(t *testing.T, fc config.FileConfig, sup Supervisor) (*Server, *httptest.Server, *config.FileConfig, *bytes.Buffer) {
	t.Helper()
	store, saved := memStore(fc)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := New(store, sup, manager.NewClient(nil), logger)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return srv, hs, saved, &logBuf
}

func doJSON(t *testing.T, method, url string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

func TestTokenGuard(t *testing.T) {
	_, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})

	// Wrong prefix -> 404 (the token guards every /api route).
	resp, _ := doJSON(t, http.MethodGet, hs.URL+"/wrong-token/api/status", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bad-token status = %d, want 404", resp.StatusCode)
	}

	// No token at all -> 404.
	resp, _ = doJSON(t, http.MethodGet, hs.URL+"/api/status", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no-token status = %d, want 404", resp.StatusCode)
	}
}

func TestBaseURLIsLoopbackWithToken(t *testing.T) {
	srv, _, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})
	base := srv.BaseURL(4600)
	if !strings.HasPrefix(base, "http://127.0.0.1:4600/") {
		t.Fatalf("BaseURL = %q, want 127.0.0.1 loopback", base)
	}
	if !strings.HasSuffix(base, srv.PathPrefix()) {
		t.Fatalf("BaseURL = %q, want token suffix %q", base, srv.PathPrefix())
	}
	if strings.Contains(base, "0.0.0.0") {
		t.Fatalf("BaseURL must never bind 0.0.0.0: %q", base)
	}
}

func TestStatus(t *testing.T) {
	// Stand up a stub wisp broker whose GET /images answers 200.
	wisp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/images" {
			_, _ = w.Write([]byte(`{"images":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer wisp.Close()

	sup := &stubSupervisor{state: agent.State{Status: agent.StatusOnline, SessionID: "sess-1"}}
	fc := config.FileConfig{ManagerURL: "wss://mgr.example.com/agent", WispURL: wisp.URL, HostName: "my-box"}
	srv, hs, _, _ := testServer(t, fc, sup)

	resp, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/api/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status code = %d, body=%s", resp.StatusCode, data)
	}
	var out statusResponse
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, data)
	}
	if out.Connection.Status != agent.StatusOnline || out.Connection.SessionID != "sess-1" {
		t.Fatalf("connection = %+v, want online sess-1", out.Connection)
	}
	if out.ManagerURL != fc.ManagerURL {
		t.Fatalf("managerUrl = %q, want %q", out.ManagerURL, fc.ManagerURL)
	}
	if out.HostName != "my-box" {
		t.Fatalf("hostName = %q, want my-box", out.HostName)
	}
	if !out.Wisp.Reachable {
		t.Fatalf("wisp should be reachable, got %+v", out.Wisp)
	}
}

func TestStatusWispUnreachable(t *testing.T) {
	sup := &stubSupervisor{}
	fc := config.FileConfig{WispURL: "http://127.0.0.1:1/"} // nothing listening
	srv, hs, _, _ := testServer(t, fc, sup)

	_, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/api/status", nil)
	var out statusResponse
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Wisp.Reachable {
		t.Fatal("wisp should be unreachable")
	}
	if out.Wisp.Error == "" {
		t.Fatal("expected a wisp error reason")
	}
}

func TestGetConfigNeverReturnsSecrets(t *testing.T) {
	fc := config.FileConfig{
		ManagerURL:  "wss://mgr.example.com/agent",
		WispURL:     "http://127.0.0.1:8080",
		WispToken:   "wisp-secret-token",
		HostToken:   "host-secret-token",
		HostName:    "box",
		ControlPort: 4600,
	}
	srv, hs, _, _ := testServer(t, fc, &stubSupervisor{})

	resp, data := doJSON(t, http.MethodGet, hs.URL+srv.PathPrefix()+"/api/config", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	assertNoSecrets(t, data, fc)

	var out configView
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !out.HasHostToken || !out.HasWispToken {
		t.Fatalf("expected hasHostToken/hasWispToken true, got %+v", out)
	}
	if out.ManagerURL != fc.ManagerURL || out.WispURL != fc.WispURL || out.ControlPort != 4600 {
		t.Fatalf("safe fields wrong: %+v", out)
	}
}

func TestPostConfigUpdatesAndValidates(t *testing.T) {
	srv, hs, saved, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})
	url := hs.URL + srv.PathPrefix() + "/api/config"

	// Invalid manager URL -> 400, nothing persisted.
	resp, _ := doJSON(t, http.MethodPost, url, map[string]any{"managerUrl": "not a url ::::"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid managerUrl status = %d, want 400", resp.StatusCode)
	}

	// Valid update patches only the provided fields and persists.
	resp, data := doJSON(t, http.MethodPost, url, map[string]any{
		"managerUrl": "wss://mgr.example.com/agent",
		"wispToken":  "new-wisp-token",
		"hostName":   "renamed",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid update status = %d, body=%s", resp.StatusCode, data)
	}
	if saved.ManagerURL != "wss://mgr.example.com/agent" {
		t.Fatalf("managerUrl not persisted: %q", saved.ManagerURL)
	}
	if saved.WispToken != "new-wisp-token" {
		t.Fatalf("wispToken not persisted: %q", saved.WispToken)
	}
	if saved.HostName != "renamed" {
		t.Fatalf("hostName not persisted: %q", saved.HostName)
	}
	// The response is the safe view and must not echo the wisp token.
	if strings.Contains(string(data), "new-wisp-token") {
		t.Fatalf("POST /api/config leaked wispToken: %s", data)
	}
}

func TestRegisterSelfRegistersAndStoresToken(t *testing.T) {
	const apiKey = "registration-api-key"
	var sawAuth string
	// Stub manager POST /v1/hosts.
	mgr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/hosts" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sawAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"host-abc","agent_token":"minted-agent-token"}`))
	}))
	defer mgr.Close()

	// Manager URL supplied as the http base of the stub server.
	fc := config.FileConfig{ManagerURL: mgr.URL}
	srv, hs, saved, logBuf := testServer(t, fc, &stubSupervisor{})

	resp, data := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/register", map[string]any{
		"apiKey": apiKey,
		"name":   "prod-box",
		"label":  "east",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status = %d, body=%s", resp.StatusCode, data)
	}

	var out map[string]string
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out["hostId"] != "host-abc" {
		t.Fatalf("hostId = %q, want host-abc", out["hostId"])
	}
	// The agent token must be stored but never echoed.
	if saved.HostToken != "minted-agent-token" {
		t.Fatalf("agent token not persisted: %q", saved.HostToken)
	}
	if strings.Contains(string(data), "minted-agent-token") {
		t.Fatalf("register response leaked the agent token: %s", data)
	}
	if sawAuth != "Bearer "+apiKey {
		t.Fatalf("manager Authorization = %q, want bearer api key", sawAuth)
	}
	// Neither the api key nor the minted token may appear in any log line.
	if strings.Contains(logBuf.String(), apiKey) {
		t.Fatalf("apiKey leaked to logs")
	}
	if strings.Contains(logBuf.String(), "minted-agent-token") {
		t.Fatalf("agent token leaked to logs")
	}
}

func TestRegisterRequiresManagerURL(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})
	resp, _ := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/register", map[string]any{"apiKey": "k"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (no manager URL configured)", resp.StatusCode)
	}
}

func TestRegisterRequiresAPIKey(t *testing.T) {
	fc := config.FileConfig{ManagerURL: "http://mgr.example.com"}
	srv, hs, _, _ := testServer(t, fc, &stubSupervisor{})
	resp, _ := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/register", map[string]any{"name": "x"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (missing apiKey)", resp.StatusCode)
	}
}

func TestTokenPersistsPastedToken(t *testing.T) {
	srv, hs, saved, logBuf := testServer(t, config.FileConfig{}, &stubSupervisor{})
	const pasted = "pasted-host-token"
	resp, data := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/token", map[string]any{"hostToken": pasted})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.StatusCode, data)
	}
	if saved.HostToken != pasted {
		t.Fatalf("host token not persisted: %q", saved.HostToken)
	}
	if strings.Contains(string(data), pasted) {
		t.Fatalf("token response leaked the token: %s", data)
	}
	if strings.Contains(logBuf.String(), pasted) {
		t.Fatalf("token leaked to logs")
	}
}

func TestTokenRequiresValue(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})
	resp, _ := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/token", map[string]any{"hostToken": "  "})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestConnectDisconnectDriveSupervisor(t *testing.T) {
	sup := &stubSupervisor{}
	srv, hs, _, _ := testServer(t, config.FileConfig{}, sup)

	resp, _ := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/connect", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect status = %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/disconnect", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect status = %d", resp.StatusCode)
	}
	starts, stops := sup.counts()
	if starts != 1 || stops != 1 {
		t.Fatalf("supervisor calls = %d starts / %d stops, want 1/1", starts, stops)
	}
}

func TestDeregisterStopsAndClearsToken(t *testing.T) {
	sup := &stubSupervisor{}
	fc := config.FileConfig{HostToken: "existing-token"}
	srv, hs, saved, _ := testServer(t, fc, sup)

	resp, data := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/deregister", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deregister status = %d, body=%s", resp.StatusCode, data)
	}
	if saved.HostToken != "" {
		t.Fatalf("host token not cleared: %q", saved.HostToken)
	}
	_, stops := sup.counts()
	if stops != 1 {
		t.Fatalf("deregister should Stop the supervisor once, got %d", stops)
	}
	var out configView
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.HasHostToken {
		t.Fatalf("hasHostToken should be false after deregister")
	}
}

func TestMethodNotAllowed(t *testing.T) {
	srv, hs, _, _ := testServer(t, config.FileConfig{}, &stubSupervisor{})
	// /api/status is GET-only.
	resp, _ := doJSON(t, http.MethodPost, hs.URL+srv.PathPrefix()+"/api/status", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/status = %d, want 405", resp.StatusCode)
	}
}

// assertNoSecrets fails if any configured secret appears verbatim in data.
func assertNoSecrets(t *testing.T, data []byte, fc config.FileConfig) {
	t.Helper()
	for _, secret := range []string{fc.HostToken, fc.WispToken} {
		if secret != "" && strings.Contains(string(data), secret) {
			t.Fatalf("response leaked a secret %q: %s", secret, data)
		}
	}
}
