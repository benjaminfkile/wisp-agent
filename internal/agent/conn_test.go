package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// wsURL rewrites an http(s) httptest URL to its ws(s) equivalent.
func wsURL(httpURL string) string {
	if strings.HasPrefix(httpURL, "https://") {
		return "wss://" + strings.TrimPrefix(httpURL, "https://")
	}
	return "ws://" + strings.TrimPrefix(httpURL, "http://")
}

var testUpgrader = websocket.Upgrader{}

// TestAgentHandshake verifies the agent dials with the Authorization header,
// sends a valid hello, and adopts the hello.ack the fake manager returns.
func TestAgentHandshake(t *testing.T) {
	gotAuth := make(chan string, 1)
	gotHello := make(chan tunnel.Hello, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Require the bearer token before upgrading.
		auth := r.Header.Get("Authorization")
		if auth != "Bearer secret-host-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ws, err := testUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		mt, data, err := ws.ReadMessage()
		if err != nil || mt != websocket.TextMessage {
			return
		}
		var hello tunnel.Hello
		if err := json.Unmarshal(data, &hello); err != nil {
			return
		}
		gotAuth <- auth
		gotHello <- hello

		if err := ws.WriteJSON(tunnel.NewHelloAck("sess-1", 30000, 65536, 262144, 30)); err != nil {
			return
		}
		// Hold the connection open until the client goes away.
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.ManagerURL = wsURL(srv.URL)
	cfg.HostToken = "secret-host-token"

	sessions := make(chan tunnel.HelloAck, 1)
	// The tunnel-only tests use a no-op FrameHandler so the agent skips its
	// wisp resync step (see Agent.runOnce); those tests neither run wisp nor
	// exercise the bridge, and forcing a real broker in would only add noise.
	a := New(cfg, discardLogger(), WithFrameHandler(logHandler{logger: discardLogger()}))
	a.onSession = func(ack tunnel.HelloAck) { sessions <- ack }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	select {
	case ack := <-sessions:
		if ack.SessionID != "sess-1" {
			t.Fatalf("sessionId = %q, want sess-1", ack.SessionID)
		}
		if ack.PingIntervalMs != 30000 || ack.GraceSeconds != 30 {
			t.Fatalf("params not adopted: %+v", ack)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not complete in time")
	}

	if auth := <-gotAuth; auth != "Bearer secret-host-token" {
		t.Fatalf("Authorization = %q", auth)
	}
	hello := <-gotHello
	if hello.Type != tunnel.TypeHello {
		t.Fatalf("hello type = %q", hello.Type)
	}
	if hello.Proto != tunnel.ProtocolVersion {
		t.Fatalf("hello proto = %d, want %d", hello.Proto, tunnel.ProtocolVersion)
	}
	if hello.AgentVersion == "" {
		t.Fatal("hello agentVersion empty")
	}
}

// TestAgentReconnectsAfterDrop verifies the agent redials and re-handshakes
// after the manager drops the connection.
func TestAgentReconnectsAfterDrop(t *testing.T) {
	var mu sync.Mutex
	conns := 0
	handshakes := make(chan int, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := testUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		mu.Lock()
		conns++
		n := conns
		mu.Unlock()

		if _, _, err := ws.ReadMessage(); err != nil { // hello
			return
		}
		if err := ws.WriteJSON(tunnel.NewHelloAck("sess", 30000, 65536, 262144, 30)); err != nil {
			return
		}
		handshakes <- n

		if n == 1 {
			// Drop the first connection immediately to force a reconnect.
			return
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.ManagerURL = wsURL(srv.URL)

	a := New(cfg, discardLogger(), WithFrameHandler(logHandler{logger: discardLogger()}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// First handshake.
	select {
	case n := <-handshakes:
		if n != 1 {
			t.Fatalf("first handshake number = %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first handshake did not complete")
	}

	// Reconnect → second handshake.
	select {
	case n := <-handshakes:
		if n < 2 {
			t.Fatalf("expected reconnect handshake >= 2, got %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not reconnect after drop")
	}
}

// TestAgentBacksOffOnSupersede verifies that when the manager closes the tunnel
// with a supersede reason, the agent does NOT hot-reconnect (it backs off),
// unlike a plain network drop which reconnects fast.
func TestAgentBacksOffOnSupersede(t *testing.T) {
	handshakes := make(chan int, 8)
	var mu sync.Mutex
	conns := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := testUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		mu.Lock()
		conns++
		n := conns
		mu.Unlock()

		if _, _, err := ws.ReadMessage(); err != nil { // hello
			return
		}
		if err := ws.WriteJSON(tunnel.NewHelloAck("sess", 30000, 65536, 262144, 30)); err != nil {
			return
		}
		handshakes <- n

		if n == 1 {
			// Close with a supersede reason to force the back-off path.
			msg := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "superseded by new connection")
			_ = ws.WriteControl(websocket.CloseMessage, msg, time.Now().Add(time.Second))
			return
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.ManagerURL = wsURL(srv.URL)
	// Back off well beyond the test's observation window on supersede.
	cfg.SupersedeBackoff = 30 * time.Second

	a := New(cfg, discardLogger(), WithFrameHandler(logHandler{logger: discardLogger()}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// First handshake happens promptly.
	select {
	case n := <-handshakes:
		if n != 1 {
			t.Fatalf("first handshake number = %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first handshake did not complete")
	}

	// A supersede close must NOT trigger a fast reconnect: no second handshake
	// should arrive within a window far shorter than the supersede backoff.
	select {
	case n := <-handshakes:
		t.Fatalf("agent hot-reconnected after supersede (handshake %d); expected back-off", n)
	case <-time.After(1 * time.Second):
		// Expected: still backing off.
	}
}

// stubCaps is a capabilityFetcher whose GetCapabilities returns a fixed response
// or error, letting the capability-report assembly be tested without a broker.
type stubCaps struct {
	resp wisp.CapabilitiesResponse
	err  error
}

func (s stubCaps) GetCapabilities(context.Context) (wisp.CapabilitiesResponse, error) {
	return s.resp, s.err
}

// TestIsolationCapabilityReported verifies the isolation report is assembled
// from the wisp capabilities read.
func TestIsolationCapabilityReported(t *testing.T) {
	a := New(testConfig(), discardLogger())
	a.caps = stubCaps{resp: wisp.CapabilitiesResponse{
		IsolationLevels:  []string{"shared", "vm"},
		DefaultIsolation: "vm",
	}}

	levels, def := a.isolationCapability(context.Background())
	if len(levels) != 2 || levels[0] != "shared" || levels[1] != "vm" {
		t.Fatalf("isolation levels = %+v", levels)
	}
	if def != "vm" {
		t.Fatalf("default isolation = %q, want vm", def)
	}
}

// TestIsolationCapabilityFallback verifies a failed capability read falls back to
// the conservative ["shared"]/"shared".
func TestIsolationCapabilityFallback(t *testing.T) {
	a := New(testConfig(), discardLogger())
	a.caps = stubCaps{err: errors.New("boom")}

	levels, def := a.isolationCapability(context.Background())
	if len(levels) != 1 || levels[0] != "shared" {
		t.Fatalf("fallback isolation levels = %+v, want [shared]", levels)
	}
	if def != "shared" {
		t.Fatalf("fallback default isolation = %q, want shared", def)
	}
}

// TestBuildCapabilityIncludesIsolation verifies the hello capability carries the
// isolation report alongside the image/limits block.
func TestBuildCapabilityIncludesIsolation(t *testing.T) {
	wisps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"images":["ubuntu:24.04"],"default":"ubuntu:24.04","limits":{"networks":["none"]}}`))
	}))
	defer wisps.Close()

	cfg := testConfig()
	cfg.WispURL = wisps.URL
	a := New(cfg, discardLogger())
	a.caps = stubCaps{resp: wisp.CapabilitiesResponse{
		IsolationLevels:  []string{"shared", "vm"},
		DefaultIsolation: "shared",
	}}

	cap := a.buildCapability(context.Background())
	if len(cap.Images) != 1 {
		t.Fatalf("images not parsed: %+v", cap)
	}
	if len(cap.IsolationLevels) != 2 || cap.DefaultIsolation != "shared" {
		t.Fatalf("isolation not reported: %+v", cap)
	}
}

// TestBuildCapabilityFromWisp verifies the capability is derived from wisp's
// GET /images response.
func TestBuildCapabilityFromWisp(t *testing.T) {
	wisp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"images": ["ubuntu:24.04", "alpine:3.20"],
			"default": "ubuntu:24.04",
			"os": "linux",
			"limits": {
				"max_ttl_seconds": 7200,
				"max_cpus": 4,
				"max_memory_mb": 4096,
				"pids_limit": 1024,
				"networks": ["none", "bridge"]
			}
		}`))
	}))
	defer wisp.Close()

	cfg := testConfig()
	cfg.WispURL = wisp.URL
	a := New(cfg, discardLogger())

	cap := a.buildCapability(context.Background())
	if len(cap.Images) != 2 || cap.Default != "ubuntu:24.04" {
		t.Fatalf("images/default not parsed: %+v", cap)
	}
	if cap.OS != "linux" {
		t.Fatalf("os not parsed: %+v", cap)
	}
	if cap.Limits.MaxTTLSeconds != 7200 || cap.Limits.MaxCPUs != 4 || cap.Limits.MaxMemoryMB != 4096 {
		t.Fatalf("limits not parsed: %+v", cap.Limits)
	}
	if cap.Limits.PidsLimit != 1024 || len(cap.Limits.Networks) != 2 {
		t.Fatalf("pids/networks not parsed: %+v", cap.Limits)
	}
}

// TestBuildCapabilityOSAbsent verifies that a /images response from an older
// wisp that omits "os" degrades to an empty (unknown) OS rather than failing.
func TestBuildCapabilityOSAbsent(t *testing.T) {
	wisp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"images": ["ubuntu:24.04"],
			"default": "ubuntu:24.04",
			"limits": {"networks": ["none"]}
		}`))
	}))
	defer wisp.Close()

	cfg := testConfig()
	cfg.WispURL = wisp.URL
	a := New(cfg, discardLogger())

	cap := a.buildCapability(context.Background())
	if cap.OS != "" {
		t.Fatalf("absent os should degrade to empty, got %q", cap.OS)
	}
	if len(cap.Images) != 1 {
		t.Fatalf("images not parsed: %+v", cap)
	}
}

// TestBuildCapabilityFallback verifies a minimal, non-null capability when wisp
// is unreachable.
func TestBuildCapabilityFallback(t *testing.T) {
	cfg := testConfig()
	cfg.WispURL = "http://127.0.0.1:1" // nothing listening
	a := New(cfg, discardLogger())

	cap := a.buildCapability(context.Background())
	if cap.Images == nil || cap.Limits.Networks == nil {
		t.Fatalf("fallback capability must have non-nil slices: %+v", cap)
	}
	if len(cap.Images) != 0 {
		t.Fatalf("fallback images should be empty: %+v", cap.Images)
	}
}
