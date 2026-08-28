package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// wsURL rewrites an http(s) httptest URL to its ws(s) equivalent.
func wsURL(httpURL string) string {
	if strings.HasPrefix(httpURL, "https://") {
		return "wss://" + strings.TrimPrefix(httpURL, "https://")
	}
	return "ws://" + strings.TrimPrefix(httpURL, "http://")
}

var testUpgrader = websocket.Upgrader{}

// newImagesOnlyWispServer returns a minimal wisp mock that serves GET /images
// with a well-formed body so the agent's hello capability probe succeeds. The
// tunnel-only tests use it to satisfy the probe without spinning up a real
// bridge (the log-only handler skips resync, but the capability probe still
// runs on every connection; task #190 gates hello on it).
func newImagesOnlyWispServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"images":["ubuntu:24.04"],
			"default":"ubuntu:24.04",
			"limits":{"networks":["none"]},
			"isolation":{"supported":["shared"],"default":"shared"}
		}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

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
	// task #190 gates hello on a successful GET /images probe; give the
	// tunnel-only tests a minimal wisp mock so the probe succeeds without
	// pulling the full bridge into scope.
	cfg.WispURL = newImagesOnlyWispServer(t).URL

	sessions := make(chan tunnel.HelloAck, 1)
	// The tunnel-only tests use a no-op FrameHandler so the agent skips its
	// wisp resync step (see Agent.runOnce); those tests neither run wisp nor
	// exercise the bridge beyond the capability probe above.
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
	cfg.WispURL = newImagesOnlyWispServer(t).URL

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
	cfg.WispURL = newImagesOnlyWispServer(t).URL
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

// TestBuildCapabilityIncludesIsolation verifies the hello capability carries the
// isolation report alongside the image/limits block, sourced from the SAME
// GET /images response (task #178: single fetch, no separate capabilities
// call that could fail independently and downgrade the tier).
func TestBuildCapabilityIncludesIsolation(t *testing.T) {
	wisps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"images":["ubuntu:24.04"],
			"default":"ubuntu:24.04",
			"limits":{"networks":["none"]},
			"isolation":{"supported":["shared","vm"],"default":"shared"}
		}`))
	}))
	defer wisps.Close()

	cfg := testConfig()
	cfg.WispURL = wisps.URL
	a := New(cfg, discardLogger())

	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}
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

	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}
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

	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}
	if cap.OS != "" {
		t.Fatalf("absent os should degrade to empty, got %q", cap.OS)
	}
	if len(cap.Images) != 1 {
		t.Fatalf("images not parsed: %+v", cap)
	}
}

// TestBuildHelloCapabilityOnWispDownErrors is the task #190 anchor: when the
// local wisp broker is unreachable, buildHelloCapability MUST return a
// non-nil error after exhausting its bounded retry sequence. The old
// fallback path fabricated an empty-isolation capability that wisper-api
// silently normalized to ["shared"] and persisted, downgrading operator-gated
// hosts on any wisp blip. The new contract is: the caller drops the
// WebSocket and redials, so no hello is ever sent with a fabricated capability.
func TestBuildHelloCapabilityOnWispDownErrors(t *testing.T) {
	cfg := testConfig()
	cfg.WispURL = "http://127.0.0.1:1" // nothing listening
	a := New(cfg, discardLogger())

	_, err := a.buildHelloCapability(context.Background())
	if err == nil {
		t.Fatal("buildHelloCapability on wisp-down: err = nil, want non-nil (agent must not fabricate a capability at hello)")
	}
}

// TestBuildHelloCapabilityRetriesOnTransientFailure asserts a brief /images
// outage during the hello probe is absorbed by the bounded retry loop and
// the caller gets a real capability back with no false redial cycle for a blip.
// This mirrors TestAgentResyncRetriesOnTransientFailure: same retry policy,
// same intent (avoid dropping the connection over a transient wisp blip).
func TestBuildHelloCapabilityRetriesOnTransientFailure(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		mu.Lock()
		hits++
		n := hits
		mu.Unlock()
		if n <= 2 {
			http.Error(w, `{"error":"transient"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"images":["ubuntu:24.04"],
			"default":"ubuntu:24.04",
			"limits":{"networks":["none"]},
			"isolation":{"supported":["shared","kata","gvisor"],"default":"kata"}
		}`))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.WispURL = srv.URL
	a := New(cfg, discardLogger())

	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}
	if len(cap.IsolationLevels) != 3 || cap.DefaultIsolation != "kata" {
		t.Fatalf("recovered capability isolation = %+v / %q, want the operator-gated tiers back", cap.IsolationLevels, cap.DefaultIsolation)
	}
	mu.Lock()
	got := hits
	mu.Unlock()
	if got < 3 {
		t.Fatalf("expected at least 3 GET /images calls (2 failures + 1 success), got %d", got)
	}
}
