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
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// wispMock is a minimal in-memory wisp broker for the resync integration test.
// It serves GET /images (for the capability probe) and GET /contracts (for
// resync), and records how many times each was hit so tests can assert order.
type wispMock struct {
	mu             sync.Mutex
	contracts      []wisp.Contract
	listHits       int
	imagesHits     int
	failListBefore int // number of GET /contracts calls to fail before succeeding
}

func (m *wispMock) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			m.imagesHits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"images":["ubuntu:24.04"],"default":"ubuntu:24.04","limits":{"networks":["none"]}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			m.listHits++
			if m.listHits <= m.failListBefore {
				http.Error(w, `{"error":"transient"}`, http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(wisp.ListContractsResponse{Contracts: m.contracts})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
}

// managerMock is a minimal Wisper tunnel end that accepts one WebSocket, reads
// the hello, replies with hello.ack, and captures the first host.heartbeat.
type managerMock struct {
	url            string
	heartbeats     chan tunnel.HostHeartbeat
	helloReceived  chan tunnel.Hello
	getContractsAt int32 // wispMock's listHits value at the moment hello was received
	holdOpen       chan struct{}
}

func newManagerMock(t *testing.T, wm *wispMock) *managerMock {
	t.Helper()
	m := &managerMock{
		heartbeats:    make(chan tunnel.HostHeartbeat, 4),
		helloReceived: make(chan tunnel.Hello, 1),
		holdOpen:      make(chan struct{}),
	}
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		// Read the hello. This is our synchronization point: we snapshot the
		// wisp mock's list-hits count so the test can assert resync happened
		// BEFORE hello, not after.
		mt, data, err := ws.ReadMessage()
		if err != nil || mt != websocket.TextMessage {
			return
		}
		var hello tunnel.Hello
		if err := json.Unmarshal(data, &hello); err != nil {
			return
		}
		wm.mu.Lock()
		atomic.StoreInt32(&m.getContractsAt, int32(wm.listHits))
		wm.mu.Unlock()
		m.helloReceived <- hello

		if err := ws.WriteJSON(tunnel.NewHelloAck("sess", 30000, 65536, 262144, 30)); err != nil {
			return
		}

		// Drain inbound frames, forwarding heartbeats to the test.
		for {
			select {
			case <-m.holdOpen:
				return
			default:
			}
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt != websocket.TextMessage {
				continue
			}
			var env tunnel.Envelope
			if err := json.Unmarshal(data, &env); err != nil {
				continue
			}
			if env.Type != tunnel.TypeHostHeartbeat {
				continue
			}
			var hb tunnel.HostHeartbeat
			if err := json.Unmarshal(data, &hb); err != nil {
				continue
			}
			select {
			case m.heartbeats <- hb:
			default:
			}
		}
	}))
	m.url = wsURL(srv.URL)
	t.Cleanup(func() {
		close(m.holdOpen)
		srv.Close()
	})
	return m
}

// TestAgentResyncOnConnectPopulatesFirstHeartbeat is the acceptance-criteria
// integration test: with wisp holding N live contracts, an agent that starts
// with an empty in-memory lease map (i.e. after a restart) MUST send its first
// host.heartbeat carrying those N leases, not an empty list. Without resync
// the manager would end every active lease as container_lost immediately.
func TestAgentResyncOnConnectPopulatesFirstHeartbeat(t *testing.T) {
	// Speed the heartbeat cadence so the test does not wait 15s for a tick.
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	wm := &wispMock{contracts: []wisp.Contract{
		{ID: "c-a", ExternalID: "lease-a", Token: "tok-a", Status: "ready"},
		{ID: "c-b", ExternalID: "lease-b", Token: "tok-b", Status: "provisioning"},
		{ID: "c-untagged", ExternalID: "", Token: "tok-x", Status: "ready"},
	}}
	wisps := wm.server(t)
	t.Cleanup(wisps.Close)

	mgr := newManagerMock(t, wm)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	// The default Bridge handler is what implements Resync — do NOT inject the
	// no-op logHandler here; this test is exercising the resync path.
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// Hello must arrive AFTER at least one GET /contracts.
	select {
	case <-mgr.helloReceived:
	case <-time.After(3 * time.Second):
		t.Fatal("hello did not arrive")
	}
	if got := atomic.LoadInt32(&mgr.getContractsAt); got < 1 {
		t.Fatalf("hello arrived before any GET /contracts (listHits=%d); resync must run first", got)
	}

	// First heartbeat must carry both tagged leases (the untagged contract is
	// intentionally excluded — it cannot be bound to a Wisper lease id).
	select {
	case hb := <-mgr.heartbeats:
		if len(hb.Leases) != 2 {
			t.Fatalf("first heartbeat leases = %+v, want 2 entries (lease-a, lease-b)", hb.Leases)
		}
		byID := map[string]tunnel.LeaseStatus{}
		for _, l := range hb.Leases {
			byID[l.LeaseID] = l
		}
		if got, ok := byID["lease-a"]; !ok || got.WispContractID != "c-a" || got.Status != "ready" {
			t.Fatalf("lease-a entry = %+v (present=%v)", got, ok)
		}
		if got, ok := byID["lease-b"]; !ok || got.WispContractID != "c-b" || got.Status != "provisioning" {
			t.Fatalf("lease-b entry = %+v (present=%v)", got, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first heartbeat did not arrive")
	}
}

// TestAgentResyncRetriesOnTransientFailure asserts a brief wisp outage during
// the resync attempt is absorbed by the bounded retry loop, and the session
// still comes up with the correct lease set — no false-empty heartbeat, no
// dropped connection cycle for a blip.
func TestAgentResyncRetriesOnTransientFailure(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	wm := &wispMock{
		contracts:      []wisp.Contract{{ID: "c-a", ExternalID: "lease-a", Token: "tok-a", Status: "ready"}},
		failListBefore: 2, // first two GET /contracts return 503
	}
	wisps := wm.server(t)
	t.Cleanup(wisps.Close)

	mgr := newManagerMock(t, wm)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	select {
	case hb := <-mgr.heartbeats:
		if len(hb.Leases) != 1 || hb.Leases[0].LeaseID != "lease-a" {
			t.Fatalf("first heartbeat leases = %+v, want [lease-a]", hb.Leases)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first heartbeat did not arrive despite retry budget")
	}

	wm.mu.Lock()
	hits := wm.listHits
	wm.mu.Unlock()
	if hits < 3 {
		t.Fatalf("expected at least 3 GET /contracts (2 failures + 1 success), got %d", hits)
	}
}
