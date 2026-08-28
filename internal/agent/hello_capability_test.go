package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	// window we care about, so the hits we count are hello's alone.
	origHB := heartbeatInterval
	heartbeatInterval = 30 * time.Second
	t.Cleanup(func() { heartbeatInterval = origHB })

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
	defer cancel()
	go func() { _ = a.Run(ctx) }()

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

// TestHelloDoesNotDowngradeIsolationOnTransientFailure is the task #178
// no-downgrade anchor: when the /images probe fails at handshake time, the
// hello capability must NOT carry the fabricated ["shared"]/"shared" the old
// two-call path emitted. That fabrication silently downgraded an
// operator-gated host (kata/gvisor) to the always-available tier on any wisp
// blip. The honest report is "capability unknown": isolation_levels empty
// and default_isolation blank, so the manager doesn't route new leases as
// if the host were configured for shared-only.
func TestHelloDoesNotDowngradeIsolationOnTransientFailure(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 30 * time.Second
	t.Cleanup(func() { heartbeatInterval = origHB })

	// Split-mock: /contracts returns an empty live-lease set (so resync
	// passes and hello can be sent), but /images returns 500 (so the single
	// hello fetch fails and must NOT synthesize a shared isolation block).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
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
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	raw, hello := mgr.waitHello(t)
	if len(hello.Capability.IsolationLevels) != 0 {
		t.Fatalf("hello isolation_levels on wisp-down must be empty (capability unknown), got %+v\n raw: %s",
			hello.Capability.IsolationLevels, raw)
	}
	if hello.Capability.DefaultIsolation != "" {
		t.Fatalf("hello default_isolation on wisp-down must be empty (capability unknown), got %q\n raw: %s",
			hello.Capability.DefaultIsolation, raw)
	}
	// The exact regression: the old two-call path emitted a fabricated
	// ["shared"] on this branch. Guard the wire text so a future refactor
	// can't quietly reintroduce it.
	if strings.Contains(string(raw), `"isolation_levels":["shared"]`) {
		t.Fatalf("hello wire fabricated ["+"shared"+"] on wisp-down (downgrade regression)\n raw: %s", raw)
	}
	if strings.Contains(string(raw), `"default_isolation":"shared"`) {
		t.Fatalf("hello wire fabricated default_isolation=shared on wisp-down (downgrade regression)\n raw: %s", raw)
	}
}
