package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// captureSender is a fake FrameSender that records the frames a handler sends.
type captureSender struct {
	mu      sync.Mutex
	control []any
	binary  []tunnel.BinaryFrame
	ch      chan struct{}
}

func newCaptureSender() *captureSender {
	return &captureSender{ch: make(chan struct{}, 64)}
}

func (s *captureSender) SendControl(v any) error {
	s.mu.Lock()
	s.control = append(s.control, v)
	s.mu.Unlock()
	select {
	case s.ch <- struct{}{}:
	default:
	}
	return nil
}

func (s *captureSender) SendBinary(f tunnel.BinaryFrame) error {
	s.mu.Lock()
	// Copy the payload: the sender's caller may reuse the underlying buffer.
	data := make([]byte, len(f.Data))
	copy(data, f.Data)
	f.Data = data
	s.binary = append(s.binary, f)
	s.mu.Unlock()
	select {
	case s.ch <- struct{}{}:
	default:
	}
	return nil
}

func (s *captureSender) frames() []any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]any, len(s.control))
	copy(out, s.control)
	return out
}

// waitFor blocks until at least n control frames have been captured.
func (s *captureSender) waitFor(t *testing.T, n int) []any {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		if f := s.frames(); len(f) >= n {
			return f
		}
		select {
		case <-s.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for %d frames, got %d", n, len(s.frames()))
		}
	}
}

// fakeWisp is a configurable in-memory wisp broker for bridge tests.
type fakeWisp struct {
	mu sync.Mutex

	createStatus int // response status for POST /contracts (default 201)
	execStdout   string
	execStderr   string
	execExit     int
	getStatus    string // status body for GET /contracts/{id}
	getTTL       *int   // ttl_seconds_remaining for GET; nil omits the field entirely
	getNotFound  bool   // GET returns 404 when true
	// listContracts is the response body for GET /contracts (used by Resync).
	// nil → empty {"contracts":[]}; a fixed slice replays it verbatim. Bump
	// listErrStatus (>0) to force an HTTP error instead.
	listContracts  []wisp.Contract
	listErrStatus  int
	listBeforeHits int // number of GET /contracts calls to fail before succeeding

	// deleteStatus, when non-zero, is the HTTP status DELETE /contracts returns
	// (default 204). Use 404 to exercise the "wisp already gone" success path,
	// or 5xx to exercise the honest-release-on-failure path.
	deleteStatus int

	createBody string
	execAuth   string
	execBody   string
	deleteHits int
	getHits    int
	listHits   int
}

func (f *fakeWisp) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/contracts":
			b, _ := io.ReadAll(r.Body)
			f.createBody = string(b)
			status := f.createStatus
			if status == 0 {
				status = http.StatusCreated
			}
			if status != http.StatusCreated {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
			f.execAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			f.execBody = string(b)
			_ = json.NewEncoder(w).Encode(wisp.ExecResponse{
				Stdout: f.execStdout, Stderr: f.execStderr, ExitCode: f.execExit,
			})
		case r.Method == http.MethodDelete:
			f.deleteHits++
			status := f.deleteStatus
			if status == 0 {
				status = http.StatusNoContent
			}
			if status >= 400 {
				http.Error(w, `{"error":"boom"}`, status)
				return
			}
			w.WriteHeader(status)
		case r.Method == http.MethodGet && r.URL.Path == "/contracts":
			f.listHits++
			if f.listErrStatus != 0 || f.listHits <= f.listBeforeHits {
				status := f.listErrStatus
				if status == 0 {
					status = http.StatusInternalServerError
				}
				http.Error(w, `{"error":"resync boom"}`, status)
				return
			}
			_ = json.NewEncoder(w).Encode(wisp.ListContractsResponse{Contracts: f.listContracts})
		case r.Method == http.MethodGet:
			f.getHits++
			if f.getNotFound {
				http.Error(w, `{"error":"gone"}`, http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(wisp.GetContractResponse{
				ContractID: "c1", Status: f.getStatus, TTLSecondsRemaining: f.getTTL,
			})
		default:
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}
}

func newTestBridge(t *testing.T, fw *fakeWisp) (*Bridge, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(fw.handler())
	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{WispURL: srv.URL, WispToken: "app-token"}, client, discardLogger())
	return b, srv
}

func mustRaw(t *testing.T, v any) (tunnel.Envelope, []byte) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var env tunnel.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	return env, raw
}

func TestBridgeLeaseCreate(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope:   tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
		LeaseID:    "l1",
		Image:      "ubuntu:24.04",
		Network:    "none",
		Resources:  tunnel.LeaseResources{CPUs: 2, MemoryMB: 2048, Pids: 512},
		TTLSeconds: 3600,
		Userdata:   "u",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 2)
	accepted, ok := frames[0].(tunnel.LeaseAccepted)
	if !ok {
		t.Fatalf("frame[0] = %T, want LeaseAccepted", frames[0])
	}
	if accepted.Rid != 1 || accepted.LeaseID != "l1" || accepted.WispContractID != "c1" || accepted.Status != "ready" {
		t.Fatalf("lease.accepted = %+v", accepted)
	}
	if _, ok := frames[1].(tunnel.LeaseReady); !ok {
		t.Fatalf("frame[1] = %T, want LeaseReady", frames[1])
	}

	fw.mu.Lock()
	body := fw.createBody
	fw.mu.Unlock()
	for _, k := range []string{`"ttl_seconds":3600`, `"memory_mb":2048`, `"image":"ubuntu:24.04"`, `"network":"none"`} {
		if !strings.Contains(body, k) {
			t.Errorf("CreateContract body missing %s\n got: %s", k, body)
		}
	}

	// The lease is now tracked and reported in the heartbeat list.
	leases := b.Leases()
	if len(leases) != 1 || leases[0].LeaseID != "l1" || leases[0].WispContractID != "c1" {
		t.Fatalf("Leases() = %+v", leases)
	}
}

func TestBridgeLeaseCreateForwardsEnv(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
		LeaseID:  "l1",
		Image:    "ubuntu:24.04",
		Env:      map[string]string{"FOO": "bar"},
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	fw.mu.Lock()
	body := fw.createBody
	fw.mu.Unlock()
	if !strings.Contains(body, `"env":{"FOO":"bar"}`) {
		t.Fatalf("CreateContract body missing forwarded env\n got: %s", body)
	}
}

func TestBridgeLeaseCreateForwardsIsolation(t *testing.T) {
	// isolation on the lease.create frame reaches the CreateContract body; an
	// omitted isolation is dropped so wisp defaults it to shared.
	cases := []struct {
		name      string
		isolation string
		absent    bool
	}{
		{name: "present", isolation: "vm"},
		{name: "absent", isolation: "", absent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeWisp{}
			b, srv := newTestBridge(t, fw)
			defer srv.Close()

			sender := newCaptureSender()
			env, raw := mustRaw(t, tunnel.LeaseCreate{
				Envelope:  tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
				LeaseID:   "l1",
				Image:     "ubuntu:24.04",
				Isolation: tc.isolation,
			})
			b.HandleControl(sender, env, raw)
			sender.waitFor(t, 2)

			fw.mu.Lock()
			body := fw.createBody
			fw.mu.Unlock()
			if tc.absent {
				if strings.Contains(body, `"isolation"`) {
					t.Fatalf("isolation should be omitted when empty\n got: %s", body)
				}
				return
			}
			if !strings.Contains(body, `"isolation":"vm"`) {
				t.Fatalf("CreateContract body missing forwarded isolation\n got: %s", body)
			}
		})
	}
}

func TestBridgeLeaseCreateForwardsGpus(t *testing.T) {
	// resources.gpus on the lease.create frame reaches the CreateContract body
	// verbatim; an omitted (zero) count still forwards as gpus:0 — the agent
	// neither interprets nor defaults it.
	cases := []struct {
		name string
		gpus int
		want string
	}{
		{name: "requested", gpus: 2, want: `"gpus":2`},
		{name: "omitted", gpus: 0, want: `"gpus":0`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeWisp{}
			b, srv := newTestBridge(t, fw)
			defer srv.Close()

			sender := newCaptureSender()
			env, raw := mustRaw(t, tunnel.LeaseCreate{
				Envelope:  tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
				LeaseID:   "l1",
				Image:     "ubuntu:24.04",
				Resources: tunnel.LeaseResources{Gpus: tc.gpus},
			})
			b.HandleControl(sender, env, raw)
			sender.waitFor(t, 2)

			fw.mu.Lock()
			body := fw.createBody
			fw.mu.Unlock()
			if !strings.Contains(body, tc.want) {
				t.Fatalf("CreateContract body missing %s\n got: %s", tc.want, body)
			}
		})
	}
}

func TestBridgeExecRun(t *testing.T) {
	fw := &fakeWisp{execStdout: "hi\n", execStderr: "warn\n", execExit: 7}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	// Provision the lease first.
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	env, raw = mustRaw(t, tunnel.ExecRun{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecRun, Rid: 2},
		LeaseID:  "l1",
		Command:  "sh -c 'exit 7'",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 3)
	res, ok := frames[2].(tunnel.ExecResult)
	if !ok {
		t.Fatalf("frame[2] = %T, want ExecResult", frames[2])
	}
	// A non-zero exit is a normal result, not an error frame.
	if res.Rid != 2 || res.Stdout != "hi\n" || res.Stderr != "warn\n" || res.ExitCode != 7 {
		t.Fatalf("exec.result = %+v", res)
	}

	fw.mu.Lock()
	auth, body := fw.execAuth, fw.execBody
	fw.mu.Unlock()
	if auth != "Bearer ct1" {
		t.Fatalf("exec Authorization = %q, want per-contract token", auth)
	}
	if !strings.Contains(body, `"command":"sh -c 'exit 7'"`) {
		t.Fatalf("exec body = %q", body)
	}
}

func TestBridgeExecUnknownLease(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ExecRun{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecRun, Rid: 9},
		LeaseID:  "nope",
		Command:  "echo",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Code != "unknown_lease" || e.Rid != 9 {
		t.Fatalf("error frame = %+v", e)
	}
}

func TestBridgeExecWispError(t *testing.T) {
	// Server returns 500 on exec → wisp_error frame.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/contracts":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
		default:
			http.Error(w, `{"error":"kaboom"}`, http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{}, client, discardLogger())

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	env, raw = mustRaw(t, tunnel.ExecRun{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecRun, Rid: 2}, LeaseID: "l1", Command: "echo",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 3)
	e, ok := frames[2].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[2] = %T, want Error", frames[2])
	}
	if e.Code != "wisp_error" || e.Rid != 2 {
		t.Fatalf("error frame = %+v", e)
	}
}

func TestBridgeLeaseRelease(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	env, raw = mustRaw(t, tunnel.LeaseRelease{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseRelease, Rid: 3}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 3)
	rel, ok := frames[2].(tunnel.LeaseReleased)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseReleased", frames[2])
	}
	if rel.Rid != 3 || rel.LeaseID != "l1" {
		t.Fatalf("lease.released = %+v", rel)
	}

	fw.mu.Lock()
	hits := fw.deleteHits
	fw.mu.Unlock()
	if hits != 1 {
		t.Fatalf("DeleteContract hits = %d, want 1", hits)
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("lease not dropped: %+v", leases)
	}
}

func TestBridgeLeaseCreateFailure(t *testing.T) {
	fw := &fakeWisp{createStatus: http.StatusInternalServerError}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 5}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	failed, ok := frames[0].(tunnel.LeaseFailed)
	if !ok {
		t.Fatalf("frame[0] = %T, want LeaseFailed", frames[0])
	}
	if failed.Rid != 5 || failed.LeaseID != "l1" || failed.Error == "" {
		t.Fatalf("lease.failed = %+v", failed)
	}
	// A non-409 failure carries no machine-readable code (current behavior).
	if failed.Code != "" {
		t.Fatalf("non-409 lease.failed should carry no code, got %q", failed.Code)
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("failed lease should not be tracked: %+v", leases)
	}
}

// TestBridgeLeaseCreateAtCapacity asserts that a wisp POST /contracts HTTP 409
// (host at capacity) surfaces upward as a lease.failed carrying the
// machine-readable "at_capacity" code, so the manager can map it to its own
// typed error instead of a generic upstream failure.
func TestBridgeLeaseCreateAtCapacity(t *testing.T) {
	fw := &fakeWisp{createStatus: http.StatusConflict}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 5}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	failed, ok := frames[0].(tunnel.LeaseFailed)
	if !ok {
		t.Fatalf("frame[0] = %T, want LeaseFailed", frames[0])
	}
	if failed.Rid != 5 || failed.LeaseID != "l1" {
		t.Fatalf("lease.failed = %+v", failed)
	}
	if failed.Code != "at_capacity" {
		t.Fatalf("409 lease.failed code = %q, want %q", failed.Code, "at_capacity")
	}
	if failed.Error == "" {
		t.Fatalf("409 lease.failed should still carry a human-readable error")
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("failed lease should not be tracked: %+v", leases)
	}
}

// TestBridgeLeaseCreateForwardsExternalID asserts that lease.create passes the
// Wisper lease id down to wisp as external_id, so wisp can tag the container
// and hand it back on GET /contracts for the agent to re-adopt after a restart.
func TestBridgeLeaseCreateForwardsExternalID(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
		LeaseID:  "lease-xyz",
		Image:    "ubuntu:24.04",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	fw.mu.Lock()
	body := fw.createBody
	fw.mu.Unlock()
	if !strings.Contains(body, `"external_id":"lease-xyz"`) {
		t.Fatalf("CreateContract body missing external_id\n got: %s", body)
	}
}

// TestBridgeResyncRebuildsLeaseMap asserts Resync replaces b.leases with the
// live set wisp reports on GET /contracts, keyed by external_id.
func TestBridgeResyncRebuildsLeaseMap(t *testing.T) {
	fw := &fakeWisp{listContracts: []wisp.Contract{
		{ID: "c-alpha", ExternalID: "lease-alpha", Token: "tok-alpha", Status: "ready"},
		{ID: "c-beta", ExternalID: "lease-beta", Token: "tok-beta", Status: "provisioning"},
	}}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	// Seed a stale entry so we can prove Resync replaces (not merges) the map.
	b.mu.Lock()
	b.leases["stale-lease"] = &leaseState{contractID: "stale", contractToken: "stale-tok", status: "ready"}
	b.mu.Unlock()

	if err := b.Resync(context.Background()); err != nil {
		t.Fatalf("Resync: %v", err)
	}

	leases := b.Leases()
	if len(leases) != 2 {
		t.Fatalf("Leases() length = %d, want 2 (stale entry not replaced?)", len(leases))
	}
	byID := map[string]tunnel.LeaseStatus{}
	for _, l := range leases {
		byID[l.LeaseID] = l
	}
	if got, ok := byID["lease-alpha"]; !ok || got.WispContractID != "c-alpha" || got.Status != "ready" {
		t.Fatalf("lease-alpha entry = %+v (present=%v)", got, ok)
	}
	if got, ok := byID["lease-beta"]; !ok || got.WispContractID != "c-beta" || got.Status != "provisioning" {
		t.Fatalf("lease-beta entry = %+v (present=%v)", got, ok)
	}
	if _, ok := byID["stale-lease"]; ok {
		t.Fatalf("stale lease should be evicted by resync, got %+v", byID)
	}

	// The tokens the resync loaded must reach subsequent lease.release calls so
	// wisp accepts the per-contract auth.
	env, raw := mustRaw(t, tunnel.LeaseRelease{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseRelease, Rid: 9},
		LeaseID:  "lease-alpha",
	})
	sender := newCaptureSender()
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 1)
	fw.mu.Lock()
	hits := fw.deleteHits
	fw.mu.Unlock()
	if hits != 1 {
		t.Fatalf("DeleteContract hits after resync = %d, want 1", hits)
	}
}

// TestBridgeResyncSkipsContractsWithoutExternalID asserts contracts wisp holds
// that carry no external_id (foreign or created by an older un-tagged agent)
// are excluded from the lease map — they cannot be bound to a Wisper lease.
func TestBridgeResyncSkipsContractsWithoutExternalID(t *testing.T) {
	fw := &fakeWisp{listContracts: []wisp.Contract{
		{ID: "c-tagged", ExternalID: "lease-1", Token: "tok-1", Status: "ready"},
		{ID: "c-untagged", ExternalID: "", Token: "tok-2", Status: "ready"},
	}}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	if err := b.Resync(context.Background()); err != nil {
		t.Fatalf("Resync: %v", err)
	}

	leases := b.Leases()
	if len(leases) != 1 {
		t.Fatalf("Leases() = %+v, want only the tagged lease", leases)
	}
	if leases[0].LeaseID != "lease-1" || leases[0].WispContractID != "c-tagged" {
		t.Fatalf("leases[0] = %+v", leases[0])
	}
}

// TestBridgeResyncPropagatesError asserts wisp errors are surfaced so the
// caller (agent.runOnce) can retry / bubble up rather than proceeding with an
// incomplete lease map.
func TestBridgeResyncPropagatesError(t *testing.T) {
	fw := &fakeWisp{listErrStatus: http.StatusServiceUnavailable}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	err := b.Resync(context.Background())
	if err == nil {
		t.Fatal("Resync: want error, got nil")
	}
	var apiErr *wisp.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("Resync err = %v, want APIError 503", err)
	}
	if len(b.Leases()) != 0 {
		t.Fatalf("lease map should be untouched on error, got %+v", b.Leases())
	}
}

func TestBridgeTTLExpiry(t *testing.T) {
	// wisp reports the contract gone (404). The agent cannot tell a
	// TTL-triggered cleanup from an out-of-band delete apart, so the surfaced
	// reason is "lost" (mapped to container_lost upstream), not "expired".
	fw := &fakeWisp{getNotFound: true}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	// Wire the active sender and run one expiry check: wisp reports the contract
	// gone (404) → lease.ended{reason:"lost"} is pushed and the lease is dropped.
	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	frames := sender.waitFor(t, 3)
	ended, ok := frames[2].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseEnded", frames[2])
	}
	if ended.LeaseID != "l1" || ended.Reason != "lost" {
		t.Fatalf("lease.ended = %+v, want reason \"lost\" for 404 (container may have been deleted out-of-band)", ended)
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("gone lease should be dropped: %+v", leases)
	}
}

// TestBridgeTTLExpiryExpiredStatus is the positive anchor for the "expired"
// reason: when wisp explicitly reports the contract's TTL as reached, the
// surfaced reason MUST be "expired" (not "lost"), so the manager can bucket a
// graceful TTL expiry apart from container_lost.
func TestBridgeTTLExpiryExpiredStatus(t *testing.T) {
	zero := 0
	fw := &fakeWisp{getStatus: "running", getTTL: &zero}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	frames := sender.waitFor(t, 3)
	ended, ok := frames[2].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseEnded", frames[2])
	}
	if ended.LeaseID != "l1" || ended.Reason != "expired" {
		t.Fatalf("lease.ended = %+v, want reason \"expired\" when TTL reaches 0", ended)
	}
}

// TestBridgeTTLExpiryTerminalStatus is the counter-anchor: a non-"expired"
// terminal status ("failed", "dead", ...) means the container died for a
// non-TTL reason, so the surfaced reason is "lost" (container_lost upstream),
// not the false "expired" the old code emitted for every terminal state.
func TestBridgeTTLExpiryTerminalStatus(t *testing.T) {
	ttl := 3600
	fw := &fakeWisp{getStatus: "failed", getTTL: &ttl}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	frames := sender.waitFor(t, 3)
	ended, ok := frames[2].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseEnded", frames[2])
	}
	if ended.LeaseID != "l1" || ended.Reason != "lost" {
		t.Fatalf("lease.ended = %+v, want reason \"lost\" for non-expired terminal status", ended)
	}
}

// TestBridgeTTLAbsentDoesNotEndLease is the anchor for the ttl_seconds_remaining
// presence check: if wisp ever omits the field from GET /contracts/{id},
// contractEndedReason must NOT treat a missing value as 0 and end every live
// lease on the next poll. The lease stays live and its status is refreshed.
func TestBridgeTTLAbsentDoesNotEndLease(t *testing.T) {
	// getTTL is left nil → the fake omits ttl_seconds_remaining from the body.
	fw := &fakeWisp{getStatus: "running"}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)
	frameCountAfterCreate := len(sender.frames())

	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	// No lease.ended must have been sent: the lease is still live.
	for i, f := range sender.frames()[frameCountAfterCreate:] {
		if _, ok := f.(tunnel.LeaseEnded); ok {
			t.Fatalf("frame[%d] = LeaseEnded on missing ttl_seconds_remaining; would end every live lease if wisp ever omits the field",
				frameCountAfterCreate+i)
		}
	}
	// The lease is still in the live map and its status reflects wisp's view.
	leases := b.Leases()
	if len(leases) != 1 || leases[0].LeaseID != "l1" || leases[0].Status != "running" {
		t.Fatalf("Leases() = %+v, want single live lease with refreshed status", leases)
	}
}

// TestBridgeLeaseEndedDeferredWhenTunnelDown is the AC-172 anchor: when the
// TTL poller detects a lease is gone and no sender is available (tunnel is
// down), the lease.ended MUST NOT be lost. The entry stays pending — invisible
// to the heartbeat's live-lease list — until the next SetSender flushes it.
// The lease is only dropped from the map after the send succeeds. The reason
// for a 404 is "lost" (mapped to container_lost upstream) so an out-of-band
// delete is not mislabeled as a graceful TTL expiry.
func TestBridgeLeaseEndedDeferredWhenTunnelDown(t *testing.T) {
	fw := &fakeWisp{getNotFound: true}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	// Provision a lease; the create-time frames go through the passed sender
	// but no active sender is wired yet (simulating a session that dropped
	// between lease creation and the next poll tick).
	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)
	frameCountAfterCreate := len(sender.frames())

	// Poll with the tunnel still down (activeSender is nil). The lease is
	// discovered gone but the lease.ended cannot be sent yet.
	b.checkExpiredLeases(context.Background())

	// Ended-pending leases must be excluded from the heartbeat live-lease list
	// so the manager does not keep counting them as running.
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("ended-pending lease must not appear in Leases(): %+v", leases)
	}
	// No unsolicited frame should have gone out — the tunnel is down.
	if got := len(sender.frames()); got != frameCountAfterCreate {
		t.Fatalf("frames sent while tunnel down = %d, want %d (no lease.ended yet)",
			got, frameCountAfterCreate)
	}

	// Reconnect: SetSender kicks off a background flush of pending-ended leases.
	b.SetSender(sender)

	frames := sender.waitFor(t, frameCountAfterCreate+1)
	ended, ok := frames[len(frames)-1].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("last frame = %T, want LeaseEnded", frames[len(frames)-1])
	}
	if ended.LeaseID != "l1" || ended.Reason != "lost" {
		t.Fatalf("lease.ended = %+v, want reason \"lost\" for 404", ended)
	}

	// After successful delivery the entry is removed entirely — it must never
	// reappear in a subsequent heartbeat's live-lease list.
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("delivered ended lease must be dropped from map: %+v", leases)
	}
}

// TestBridgeLeaseReleaseWispFailure is the AC-173 anchor for the honest-release
// path: when DeleteContract fails the agent MUST NOT send lease.released (that
// would tell the manager the container is torn down when it may still be
// running). Instead an error frame goes out and the lease stays tracked so the
// manager can retry.
func TestBridgeLeaseReleaseWispFailure(t *testing.T) {
	fw := &fakeWisp{deleteStatus: http.StatusInternalServerError}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	env, raw = mustRaw(t, tunnel.LeaseRelease{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseRelease, Rid: 3}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 3)
	e, ok := frames[2].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[2] = %T, want Error (not LeaseReleased)", frames[2])
	}
	if e.Code != "wisp_error" || e.Rid != 3 {
		t.Fatalf("error frame = %+v", e)
	}
	// Explicit anti-check: no lease.released was smuggled through.
	for i, f := range frames {
		if _, ok := f.(tunnel.LeaseReleased); ok {
			t.Fatalf("frame[%d] = LeaseReleased on failed release; manager would falsely mark lease released", i)
		}
	}
	// Lease stays tracked so the manager can retry.
	if leases := b.Leases(); len(leases) != 1 || leases[0].LeaseID != "l1" {
		t.Fatalf("failed release must keep lease tracked, got %+v", leases)
	}
}

// TestBridgeLeaseReleaseWispNotFound is the AC-173 counter-anchor: a
// DeleteContract 404 means wisp already tore the contract down, so from the
// agent's perspective the release succeeded — lease.released goes out and the
// entry is dropped.
func TestBridgeLeaseReleaseWispNotFound(t *testing.T) {
	fw := &fakeWisp{deleteStatus: http.StatusNotFound}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	env, raw = mustRaw(t, tunnel.LeaseRelease{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseRelease, Rid: 7}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 3)
	rel, ok := frames[2].(tunnel.LeaseReleased)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseReleased (404 counts as success)", frames[2])
	}
	if rel.Rid != 7 || rel.LeaseID != "l1" {
		t.Fatalf("lease.released = %+v", rel)
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("lease should be dropped on 404: %+v", leases)
	}
}

// TestBridgeLeaseStatusRefreshedByPoller is the AC-175 anchor: the TTL poller
// writes the freshly-fetched contract status back into the lease map, so
// Leases() (and thus the next heartbeat) reflects wisp's current view rather
// than the value captured at lease.create time.
func TestBridgeLeaseStatusRefreshedByPoller(t *testing.T) {
	// wisp reports the lease as still running at create (status "ready" in the
	// stub), then transitions to a new non-terminal status "running" that the
	// poller must propagate into the map.
	ttl := 3600
	fw := &fakeWisp{getStatus: "running", getTTL: &ttl}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	// Baseline: create-time status is "ready" (from the fakeWisp create body).
	leases := b.Leases()
	if len(leases) != 1 || leases[0].Status != "ready" {
		t.Fatalf("baseline leases = %+v, want single lease with status \"ready\"", leases)
	}

	// One poll tick: wisp's GET says "running" → the map must be updated.
	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	leases = b.Leases()
	if len(leases) != 1 || leases[0].Status != "running" {
		t.Fatalf("post-poll leases = %+v, want status refreshed to \"running\"", leases)
	}
}
