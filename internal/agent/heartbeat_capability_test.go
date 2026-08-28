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

// mutableImagesServer is an httptest wisp mock whose /images capacity payload can
// be swapped mid-run to simulate wisp state drift (e.g. a contract release
// dropping active_contracts). GET /contracts always returns an empty list so
// the resync path is a no-op — this fixture is focused on capability polling.
type mutableImagesServer struct {
	*httptest.Server

	mu           sync.Mutex
	imagesBody   []byte
	imagesStatus int
	imagesHits   int32
}

func newMutableImagesServer(initialBody string) *mutableImagesServer {
	m := &mutableImagesServer{
		imagesBody:   []byte(initialBody),
		imagesStatus: http.StatusOK,
	}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			m.mu.Lock()
			body := append([]byte(nil), m.imagesBody...)
			status := m.imagesStatus
			m.mu.Unlock()
			atomic.AddInt32(&m.imagesHits, 1)
			if status != http.StatusOK {
				http.Error(w, `{"error":"boom"}`, status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	return m
}

func (m *mutableImagesServer) setImages(body string) {
	m.mu.Lock()
	m.imagesBody = []byte(body)
	m.imagesStatus = http.StatusOK
	m.mu.Unlock()
}

func (m *mutableImagesServer) setUnreachable() {
	m.mu.Lock()
	m.imagesStatus = http.StatusInternalServerError
	m.mu.Unlock()
}

// heartbeatCaptureManager is a Wisper tunnel mock that accepts one WebSocket,
// discards the hello, and streams every host.heartbeat it sees to a channel.
type heartbeatCaptureManager struct {
	url        string
	heartbeats chan tunnel.HostHeartbeat
	rawFrames  chan []byte
	closeOnce  sync.Once
	closed     chan struct{}
}

func newHeartbeatCaptureManager(t *testing.T) *heartbeatCaptureManager {
	t.Helper()
	m := &heartbeatCaptureManager{
		heartbeats: make(chan tunnel.HostHeartbeat, 32),
		rawFrames:  make(chan []byte, 32),
		closed:     make(chan struct{}),
	}
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		// Consume the hello, ack it, then drain forever.
		if _, _, err := ws.ReadMessage(); err != nil {
			return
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
			raw := append([]byte(nil), data...)
			select {
			case m.rawFrames <- raw:
			default:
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
		m.closeOnce.Do(func() { close(m.closed) })
		srv.Close()
	})
	return m
}

// waitHeartbeat blocks for the next captured heartbeat (raw JSON + decoded).
func (m *heartbeatCaptureManager) waitHeartbeat(t *testing.T) ([]byte, tunnel.HostHeartbeat) {
	t.Helper()
	select {
	case raw := <-m.rawFrames:
		var hb tunnel.HostHeartbeat
		if err := json.Unmarshal(raw, &hb); err != nil {
			t.Fatalf("decode heartbeat: %v", err)
		}
		return raw, hb
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for host.heartbeat")
	}
	return nil, tunnel.HostHeartbeat{}
}

// drainHeartbeats empties any already-captured heartbeats without blocking, so
// callers can synchronize on "the NEXT heartbeat" after a state change.
func (m *heartbeatCaptureManager) drainHeartbeats() {
	for {
		select {
		case <-m.heartbeats:
		case <-m.rawFrames:
		default:
			return
		}
	}
}

// TestHeartbeatCarriesCapabilityFromWisp is the AC-168 anchor: every
// host.heartbeat carries a capability block whose capacity reflects what the
// local wisp broker reports on GET /images. The wire also carries the
// isolation/images sub-blocks in the same shape as hello.
func TestHeartbeatCarriesCapabilityFromWisp(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	wisps := newMutableImagesServer(`{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"os": "linux",
		"limits": {"max_ttl_seconds": 3600, "max_cpus": 2, "max_memory_mb": 2048, "pids_limit": 512, "networks": ["none"]},
		"isolation": {"levels": ["shared","vm"], "default": "shared"},
		"capacity": {"max_contracts": 16, "active_contracts": 3, "total_cpus": 8, "used_cpus": 1.5, "total_memory_mb": 32768, "used_memory_mb": 4096}
	}`)
	t.Cleanup(wisps.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	raw, hb := mgr.waitHeartbeat(t)
	if hb.Capability == nil {
		t.Fatalf("first heartbeat missing capability block\n raw: %s", raw)
	}
	if hb.Capability.Capacity == nil {
		t.Fatalf("first heartbeat capability missing capacity block: %+v", hb.Capability)
	}
	c := hb.Capability.Capacity
	if c.MaxContracts != 16 || c.ActiveContracts != 3 || c.UsedCPUs != 1.5 {
		t.Fatalf("heartbeat capacity = %+v, want MaxContracts=16 ActiveContracts=3 UsedCPUs=1.5", c)
	}
	if len(hb.Capability.Images) == 0 || hb.Capability.Default != "ubuntu:24.04" {
		t.Fatalf("heartbeat capability images/default = %+v", hb.Capability)
	}
	// Wire shape: the "capability" key is present and nested keys carry the
	// snake_case field names wisper-api expects (task AC-171).
	s := string(raw)
	for _, k := range []string{
		`"capability":`, `"max_contracts":16`, `"active_contracts":3`,
		`"used_cpus":1.5`, `"total_memory_mb":32768`,
	} {
		if !strings.Contains(s, k) {
			t.Errorf("heartbeat JSON missing %s\n got: %s", k, s)
		}
	}
	// Load carries the running-lease count at minimum (empty here → 0 is fine,
	// but the load block itself must appear so the manager doesn't fall back).
	if hb.Load == nil {
		t.Fatalf("heartbeat load block missing")
	}
}

// TestHeartbeatCapacityRefreshWithoutReconnect is the AC-169 anchor: when wisp's
// capacity changes mid-session (here, active_contracts drops from 3→2 to
// simulate a contract release), the NEXT heartbeat carries the new value
// upstream — no reconnect required.
func TestHeartbeatCapacityRefreshWithoutReconnect(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	initial := `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"capacity": {"max_contracts": 16, "active_contracts": 3, "total_cpus": 8, "used_cpus": 1.5, "total_memory_mb": 32768, "used_memory_mb": 4096}
	}`
	wisps := newMutableImagesServer(initial)
	t.Cleanup(wisps.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// First heartbeat: 3 active contracts.
	_, hb := mgr.waitHeartbeat(t)
	if hb.Capability == nil || hb.Capability.Capacity == nil || hb.Capability.Capacity.ActiveContracts != 3 {
		t.Fatalf("first heartbeat active_contracts = %+v, want 3", hb.Capability)
	}
	baseHits := atomic.LoadInt32(&wisps.imagesHits)

	// Simulate a wisp state change: one contract released → active drops.
	wisps.setImages(`{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"capacity": {"max_contracts": 16, "active_contracts": 2, "total_cpus": 8, "used_cpus": 1.0, "total_memory_mb": 32768, "used_memory_mb": 3072}
	}`)
	mgr.drainHeartbeats()

	// A subsequent heartbeat must reflect the new active_contracts. Poll for a
	// small budget of ticks — the one already in flight when we swapped may
	// still carry the old value.
	deadline := time.After(3 * time.Second)
	saw := false
	for !saw {
		select {
		case <-deadline:
			t.Fatal("capacity refresh did not reach manager within one heartbeat interval")
		case hb := <-mgr.heartbeats:
			if hb.Capability != nil && hb.Capability.Capacity != nil && hb.Capability.Capacity.ActiveContracts == 2 {
				saw = true
			}
		}
	}
	if atomic.LoadInt32(&wisps.imagesHits) <= baseHits {
		t.Fatalf("wisp /images was not re-polled after the state change (hits stayed at %d)", baseHits)
	}
}

// TestHeartbeatOmitsCapabilityWhenWispDown is the AC-170 anchor: when the local
// wisp broker's /images probe fails at heartbeat time, the capability field is
// entirely absent from the wire (not a fabricated minimal one). That lets the
// manager keep its last-known state instead of dropping into an empty
// capability the moment wisp blips. The resync path (GET /contracts) still
// works so the session comes up in the first place; the hello probe (first
// /images hit) succeeds so we get a session at all (task #190 gates hello on
// a real probe); every subsequent /images call fails, exercising the
// heartbeat's per-tick capability fetch.
func TestHeartbeatOmitsCapabilityWhenWispDown(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	// Split-mock: /contracts returns an empty live-lease set (so resync
	// passes and hello can be sent). /images serves a healthy body for the
	// first call (satisfying the hello capability probe that task #190 now
	// gates hello on) and returns 500 for every call after that, so the
	// heartbeat's per-tick capability fetch fails and must OMIT the
	// capability field.
	var imagesCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			if atomic.AddInt32(&imagesCalls, 1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{
					"images":["ubuntu:24.04"],
					"default":"ubuntu:24.04",
					"limits":{"networks":["none"]},
					"isolation":{"supported":["shared"],"default":"shared"},
					"capacity":{"max_contracts":4,"active_contracts":0,"total_cpus":2,"used_cpus":0,"total_memory_mb":4096,"used_memory_mb":0}
				}`)
				return
			}
			http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = srv.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// The first heartbeat after hello must show the wisp-down handling.
	deadline := time.After(3 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for wisp-down heartbeat")
		case raw := <-mgr.rawFrames:
			var hb tunnel.HostHeartbeat
			if err := json.Unmarshal(raw, &hb); err != nil {
				t.Fatalf("decode heartbeat: %v", err)
			}
			if hb.Capability != nil {
				// A heartbeat can slip in that races the /images call before
				// the mock flips; keep waiting for the wisp-down one.
				continue
			}
			if strings.Contains(string(raw), `"capability"`) {
				t.Fatalf("wisp-down heartbeat wire must not carry a capability key\n raw: %s", raw)
			}
			// The heartbeat itself still goes out; only capability is dropped.
			if !strings.Contains(string(raw), `"t":"host.heartbeat"`) {
				t.Fatalf("heartbeat frame not sent\n raw: %s", raw)
			}
			// The wisp-down heartbeat must also carry the explicit "degraded"
			// status so the manager stops routing new leases here (task #53).
			if hb.Status != "degraded" {
				t.Fatalf("wisp-down heartbeat status = %q, want \"degraded\"", hb.Status)
			}
			if !strings.Contains(string(raw), `"status":"degraded"`) {
				t.Fatalf("wisp-down heartbeat wire missing status=degraded\n raw: %s", raw)
			}
			return
		}
	}
}

// TestHeartbeatStatusDegradedRecoversWhenWispReturns is the AC-174 anchor: an
// agent whose local wisp broker goes down mid-session must (a) flag the host
// as degraded in the very next heartbeat so the manager stops routing new
// leases here, and (b) clear the degraded flag automatically once wisp
// returns (no agent restart required). Hello runs first with wisp healthy
// (task #190 gates hello on a real probe), then the mock flips /images
// down, then back up, so we exercise both the degrade and the recovery in a
// single session.
func TestHeartbeatStatusDegradedRecoversWhenWispReturns(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	// Split-mock: /contracts always works. /images starts healthy so hello
	// can be sent; the test flips it to failing (heartbeat degrades) and
	// then back to healthy (heartbeat recovers) mid-run.
	var mu sync.Mutex
	imagesOK := true
	imagesBody := `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"isolation": {"supported": ["shared"], "default": "shared"},
		"capacity": {"max_contracts": 4, "active_contracts": 0, "total_cpus": 2, "used_cpus": 0, "total_memory_mb": 4096, "used_memory_mb": 0}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			mu.Lock()
			ok := imagesOK
			body := imagesBody
			mu.Unlock()
			if !ok {
				http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = srv.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	// Phase 1 (wisp healthy): at least one heartbeat carries a capability
	// block (proves the session is established through hello and the
	// heartbeat path is fetching /images).
	_, hb := mgr.waitHeartbeat(t)
	if hb.Capability == nil {
		t.Fatalf("healthy-phase heartbeat must carry capability, got %+v", hb)
	}
	if hb.Status != "" {
		t.Fatalf("healthy-phase heartbeat status = %q, want empty", hb.Status)
	}

	// Phase 2 (flip /images down): the next heartbeat must degrade.
	mu.Lock()
	imagesOK = false
	mu.Unlock()
	mgr.drainHeartbeats()

	deadline := time.After(3 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("heartbeat did not degrade after wisp went down")
		case hb := <-mgr.heartbeats:
			if hb.Status == "degraded" && hb.Capability == nil {
				goto phase3
			}
		}
	}
phase3:
	// Phase 3 (bring wisp back) and let subsequent heartbeats settle. The
	// degraded flag must clear automatically without a reconnect.
	mu.Lock()
	imagesOK = true
	mu.Unlock()
	mgr.drainHeartbeats()

	deadline = time.After(3 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("degraded status did not clear after wisp came back")
		case hb := <-mgr.heartbeats:
			if hb.Status == "" && hb.Capability != nil {
				// Recovered: capability is present again, status field is absent.
				return
			}
		}
	}
}

// TestBuildHeartbeatCapabilityWispUnreachable is the direct unit test for the
// wisp-unreachable branch: buildHeartbeatCapability MUST return (nil,
// "degraded") — nil so the caller can omit the capability field, and
// "degraded" so the heartbeat visibly tells the manager to stop routing new
// leases here.
func TestBuildHeartbeatCapabilityWispUnreachable(t *testing.T) {
	cfg := testConfig()
	cfg.WispURL = "http://127.0.0.1:1"
	a := New(cfg, discardLogger())
	got, status := a.buildHeartbeatCapability(context.Background())
	if got != nil {
		t.Fatalf("wisp unreachable: buildHeartbeatCapability = %+v, want nil", got)
	}
	if status != "degraded" {
		t.Fatalf("wisp unreachable: status = %q, want \"degraded\"", status)
	}
}

// TestBuildHeartbeatCapabilityFromWisp is the direct unit test for the happy
// path: buildHeartbeatCapability returns the same capability shape as hello
// (images/limits/isolation/capacity present) when wisp responds normally, and
// the isolation block is derived from the SAME /images response — not a
// separate capabilities call — so a transient blip on a second call could
// never downgrade the reported tier.
func TestBuildHeartbeatCapabilityFromWisp(t *testing.T) {
	wisps := newMutableImagesServer(`{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"isolation": {"supported": ["shared","kata","gvisor"], "default": "kata"},
		"capacity": {"max_contracts": 8, "active_contracts": 1, "total_cpus": 4, "used_cpus": 0.5, "total_memory_mb": 16384, "used_memory_mb": 1024}
	}`)
	t.Cleanup(wisps.Close)

	cfg := testConfig()
	cfg.WispURL = wisps.URL
	a := New(cfg, discardLogger())

	cap, status := a.buildHeartbeatCapability(context.Background())
	if cap == nil {
		t.Fatal("buildHeartbeatCapability = nil, want capability from wisp")
	}
	if status != "" {
		t.Fatalf("healthy wisp: status = %q, want empty", status)
	}
	if cap.Capacity == nil || cap.Capacity.MaxContracts != 8 {
		t.Fatalf("capacity = %+v, want MaxContracts=8", cap.Capacity)
	}
	if len(cap.IsolationLevels) != 3 || cap.DefaultIsolation != "kata" {
		t.Fatalf("isolation not derived from /images response: %+v", cap)
	}
	// Exactly one /images fetch: capability and isolation come from the same
	// response, not two round trips (task #64 AC-219).
	if got := atomic.LoadInt32(&wisps.imagesHits); got != 1 {
		t.Fatalf("buildHeartbeatCapability performed %d /images fetches, want exactly 1", got)
	}
}

// TestHeartbeatSingleImagesFetchPerTick is the AC-219 anchor: over N
// heartbeats, the local wisp broker sees EXACTLY N GET /images requests (plus
// the ONE fetch hello performs at handshake time; task #178 collapsed the
// old two-call hello path into the same single-fetch builder). Two per tick,
// the shape before that fix, would double the failure surface on the hot
// path.
func TestHeartbeatSingleImagesFetchPerTick(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 100 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	wisps := newMutableImagesServer(`{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"isolation": {"supported": ["shared","kata"], "default": "kata"},
		"capacity": {"max_contracts": 4, "active_contracts": 0, "total_cpus": 2, "used_cpus": 0, "total_memory_mb": 4096, "used_memory_mb": 0}
	}`)
	t.Cleanup(wisps.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = wisps.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()

	// Collect the first N heartbeats then cancel so the ticker stops firing
	// (any in-flight tick still completes; we count them below by draining
	// remaining frames). Comparing the total /images count against the total
	// heartbeats delivered proves exactly one fetch per tick.
	const N = 5
	for i := 0; i < N; i++ {
		mgr.waitHeartbeat(t)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not shut down after cancel")
	}

	// Drain frames that fired after our loop but before cancel took effect.
	count := N
drainLoop:
	for {
		select {
		case <-mgr.rawFrames:
			count++
		default:
			break drainLoop
		}
	}

	// Hello performs exactly one /images fetch (task #178 collapsed the old
	// two-call hello path into the same single-fetch builder the heartbeat
	// uses). Everything after that must be exactly one per heartbeat tick.
	//
	// The pre-fix shape was two hello fetches (image block plus a separate
	// wisp.Client.GetCapabilities call for isolation); collapsing to one is
	// what this test now anchors.
	const helloFetches = 1
	want := int32(helloFetches + count)
	if got := atomic.LoadInt32(&wisps.imagesHits); got != want {
		t.Fatalf("/images fetches = %d, want %d (%d hello + %d heartbeats × 1/tick)",
			got, want, helloFetches, count)
	}
}

// TestHeartbeatNeverDowngradesIsolationOnTransientFailure is the AC-220
// anchor: with wisp flipping between success and failure, no heartbeat may
// carry a capability whose isolation is the fallback ["shared"]/"shared"
// while the rest of the block ships. Either capability is fully present with
// the operator-gated tiers, or capability is omitted entirely. Fabricating a
// partially-degraded block would misrepresent an operator-gated host to the
// manager for a full heartbeat interval on every wisp blip.
func TestHeartbeatNeverDowngradesIsolationOnTransientFailure(t *testing.T) {
	origHB := heartbeatInterval
	heartbeatInterval = 50 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origHB })

	fullIsolation := []string{"shared", "kata", "gvisor"}
	imagesBody := `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"networks": ["none"]},
		"isolation": {"supported": ["shared","kata","gvisor"], "default": "kata"},
		"capacity": {"max_contracts": 4, "active_contracts": 0, "total_cpus": 2, "used_cpus": 0, "total_memory_mb": 4096, "used_memory_mb": 0}
	}`

	var mu sync.Mutex
	imagesOK := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			_, _ = io.WriteString(w, `{"contracts":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/images":
			mu.Lock()
			ok := imagesOK
			// Flip for the next request to interleave success/failure ticks.
			imagesOK = !imagesOK
			mu.Unlock()
			if !ok {
				http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, imagesBody)
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	mgr := newHeartbeatCaptureManager(t)
	cfg := testConfig()
	cfg.WispURL = srv.URL
	cfg.ManagerURL = mgr.url
	a := New(cfg, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()

	seenPresent, seenOmitted := false, false
	for i := 0; i < 8; i++ {
		_, hb := mgr.waitHeartbeat(t)
		if hb.Capability == nil {
			// Fetch failed: capability entirely omitted, status must be
			// "degraded" (task #53 signal preserved).
			seenOmitted = true
			if hb.Status != "degraded" {
				t.Fatalf("heartbeat %d omitted capability but status = %q, want \"degraded\"", i, hb.Status)
			}
			continue
		}
		// Capability present: isolation MUST be the full operator-gated tier
		// set from wisp — never the fallback ["shared"] alone. That fallback
		// with the rest of the block still shipping is the exact downgrade
		// this test guards against.
		if !equalStringSets(hb.Capability.IsolationLevels, fullIsolation) {
			t.Fatalf("heartbeat %d downgraded isolation: got %+v, want %+v (capability present but isolation is the transient-failure fallback)",
				i, hb.Capability.IsolationLevels, fullIsolation)
		}
		if hb.Capability.DefaultIsolation != "kata" {
			t.Fatalf("heartbeat %d default isolation = %q, want \"kata\"", i, hb.Capability.DefaultIsolation)
		}
		seenPresent = true
	}
	// Sanity: the mock alternates, so both branches should have been observed.
	// If one is missing the test wasn't actually exercising the flip.
	if !seenPresent || !seenOmitted {
		t.Fatalf("test did not exercise both branches: present=%v omitted=%v", seenPresent, seenOmitted)
	}
}

// equalStringSets reports whether a and b contain the same elements
// (order-insensitive, no duplicates assumed).
func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := make(map[string]struct{}, len(a))
	for _, s := range a {
		m[s] = struct{}{}
	}
	for _, s := range b {
		if _, ok := m[s]; !ok {
			return false
		}
	}
	return true
}
