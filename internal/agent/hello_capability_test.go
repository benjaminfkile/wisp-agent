package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// helloCaptureManager is a Wisper tunnel mock that accepts one WebSocket,
// captures the hello frame, and holds the connection open. It is the hello
// analog of heartbeatCaptureManager (only the first frame is of interest).
type helloCaptureManager struct {
	url       string
	hellos    chan tunnel.Hello
	rawHellos chan []byte
	closeOnce sync.Once
	closed    chan struct{}
}

func newHelloCaptureManager(t *testing.T) *helloCaptureManager {
	t.Helper()
	m := &helloCaptureManager{
		hellos:    make(chan tunnel.Hello, 4),
		rawHellos: make(chan []byte, 4),
		closed:    make(chan struct{}),
	}
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		mt, data, err := ws.ReadMessage()
		if err != nil || mt != websocket.TextMessage {
			return
		}
		raw := append([]byte(nil), data...)
		select {
		case m.rawHellos <- raw:
		default:
		}
		var hello tunnel.Hello
		if err := json.Unmarshal(data, &hello); err == nil {
			select {
			case m.hellos <- hello:
			default:
			}
		}
		if err := ws.WriteJSON(tunnel.NewHelloAck("sess", 30000, 65536, 262144, 30)); err != nil {
			return
		}
		for {
			select {
			case <-m.closed:
				return
			default:
			}
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	m.url = wsURL(srv.URL)
	t.Cleanup(func() {
		m.closeOnce.Do(func() { close(m.closed) })
		srv.Close()
	})
	return m
}

func (m *helloCaptureManager) waitHello(t *testing.T) ([]byte, tunnel.Hello) {
	t.Helper()
	select {
	case raw := <-m.rawHellos:
		var hello tunnel.Hello
		if err := json.Unmarshal(raw, &hello); err != nil {
			t.Fatalf("decode hello: %v", err)
		}
		return raw, hello
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for hello frame")
	}
	return nil, tunnel.Hello{}
}

// TestHelloSingleImagesFetchAtHandshake is the task #178 anchor: the hello
// path must do EXACTLY ONE GET /images at handshake time (matching the
// per-tick heartbeat shape), not the two-call sequence the older code used.
// Two independent reads doubled the failure surface at hello time and let a
// transient blip on either one downgrade the advertised isolation tier while
// the rest of the block still shipped.
func TestHelloSingleImagesFetchAtHandshake(t *testing.T) {
	// A very long heartbeat interval keeps the ticker from firing during the
	// window we care about, so the hits we count are hello's alone. Restore
	// only AFTER Run has returned (see done/cancel/<-done in cleanup): the
	// conn.serve goroutine reads heartbeatInterval when it constructs its
	// ticker, so writing to the global while Run is still alive is a data
	// race under -race (task #190 anchor #1).
	origHB := heartbeatInterval
	heartbeatInterval = 30 * time.Second

	var imagesHits int32
	wisps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			atomic.AddInt32(&imagesHits, 1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"images": ["ubuntu:24.04"],
				"default": "ubuntu:24.04",
				"limits": {"networks": ["none"]},
				"isolation": {"supported": ["shared","kata","gvisor"], "default": "kata"},
				"capacity": {"max_contracts": 4, "active_contracts": 0, "total_cpus": 2, "used_cpus": 0, "total_memory_mb": 4096, "used_memory_mb": 0}
			}`)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(wisps.Close)

	mgr := newHelloCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		heartbeatInterval = origHB
	})

	// Capture the hello and verify the isolation block was carried through so
	// we know the single fetch really sourced everything.
	_, hello := mgr.waitHello(t)
	if len(hello.Capability.IsolationLevels) != 3 || hello.Capability.DefaultIsolation != "kata" {
		t.Fatalf("hello isolation not sourced from single /images fetch: %+v", hello.Capability)
	}

	if got := atomic.LoadInt32(&imagesHits); got != 1 {
		t.Fatalf("hello performed %d /images fetches, want exactly 1", got)
	}
}

// TestHelloNeverSentWhenCapabilityProbeFails is the task #190 anchor: when
// the /images probe fails at handshake time, the agent must NOT send a hello
// with a fabricated (empty) isolation block. wisper-api normalizes an empty
// isolation_levels at hello to ["shared"] and persists it, silently
// downgrading an operator-gated host (kata/gvisor) to the always-available
// tier on any wisp blip. Instead the agent retries the probe with backoff
// and, on exhaustion, drops the WebSocket and redials, exactly like a failed
// resync (task #190 anchor #2). Once wisp recovers the next redial produces
// a hello whose isolation is the real, operator-configured set.
func TestHelloNeverSentWhenCapabilityProbeFails(t *testing.T) {
	// Long heartbeat so any post-hello ticker never fires while the test
	// runs; restore only AFTER Run has returned to avoid the data race the
	// task #190 anchor #1 covers.
	origHB := heartbeatInterval
	heartbeatInterval = 30 * time.Second

	// Split-mock: /contracts always returns an empty live-lease set (resync
	// must pass so we exercise the capability-probe branch, not resync). The
	// /images handler starts broken, then flips healthy after we observe
	// enough retries so the eventual hello proves the agent never sent a
	// fabricated one during the outage.
	var mu sync.Mutex
	imagesOK := false
	fullIsolation := `{
		"images":["ubuntu:24.04"],
		"default":"ubuntu:24.04",
		"limits":{"networks":["none"]},
		"isolation":{"supported":["shared","kata","gvisor"],"default":"kata"},
		"capacity":{"max_contracts":4,"active_contracts":0,"total_cpus":2,"used_cpus":0,"total_memory_mb":4096,"used_memory_mb":0}
	}`
	var imagesHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			atomic.AddInt32(&imagesHits, 1)
			mu.Lock()
			ok := imagesOK
			mu.Unlock()
			if !ok {
				http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fullIsolation)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	mgr := newHelloCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = srv.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		heartbeatInterval = origHB
	})

	// Wait for the bounded retry loop to exhaust at least once (5 attempts
	// per connection), which guarantees a hello had every opportunity to
	// escape upstream during the outage. No hello frame must have arrived.
	deadline := time.After(5 * time.Second)
	for atomic.LoadInt32(&imagesHits) < int32(capabilityMaxAttempts) {
		select {
		case raw := <-mgr.rawHellos:
			t.Fatalf("agent sent a hello while wisp was down (must retry+redial instead)\n raw: %s", raw)
		case <-deadline:
			t.Fatalf("wisp-down: only %d /images retries observed, want at least %d",
				atomic.LoadInt32(&imagesHits), capabilityMaxAttempts)
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Flip wisp back to healthy: the reconnect loop will redial and the next
	// hello must carry the real operator-gated isolation tiers, never the
	// fabricated ["shared"] the old fallback shipped.
	mu.Lock()
	imagesOK = true
	mu.Unlock()

	select {
	case raw := <-mgr.rawHellos:
		var hello tunnel.Hello
		if err := json.Unmarshal(raw, &hello); err != nil {
			t.Fatalf("decode recovered hello: %v", err)
		}
		if len(hello.Capability.IsolationLevels) != 3 || hello.Capability.DefaultIsolation != "kata" {
			t.Fatalf("recovered hello isolation = %+v / %q, want the operator-gated tiers (never a fabricated fallback)\n raw: %s",
				hello.Capability.IsolationLevels, hello.Capability.DefaultIsolation, raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent never sent hello after wisp recovered; the reconnect loop must eventually redial")
	}
}
