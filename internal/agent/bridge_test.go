package agent

import (
	"context"
	"encoding/json"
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
	getTTL       int    // ttl_seconds_remaining for GET
	getNotFound  bool   // GET returns 404 when true

	createBody string
	execAuth   string
	execBody   string
	deleteHits int
	getHits    int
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
			w.WriteHeader(http.StatusNoContent)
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

func TestBridgeActiveLeasesEnriched(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope:   tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1},
		LeaseID:    "l1",
		Image:      "ubuntu:24.04",
		Isolation:  "vm",
		TTLSeconds: 3600,
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	leases := b.ActiveLeases()
	if len(leases) != 1 {
		t.Fatalf("ActiveLeases() = %+v, want 1 entry", leases)
	}
	li := leases[0]
	if li.LeaseID != "l1" || li.WispContractID != "c1" {
		t.Fatalf("lease identity = %+v", li)
	}
	if li.Image != "ubuntu:24.04" || li.Isolation != "vm" {
		t.Fatalf("lease enrichment = %+v, want image/isolation carried through", li)
	}
	if li.StartedAt.IsZero() {
		t.Fatalf("startedAt should be set: %+v", li)
	}
	if got := li.ExpiresAt.Sub(li.StartedAt); got != 3600*time.Second {
		t.Fatalf("expiresAt-startedAt = %s, want 1h (TTL)", got)
	}
}

func TestBridgeStopLease(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.LeaseCreate{
		Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 2)

	// The control path wires the active sender and stops the lease through the
	// shared release path: wisp DeleteContract runs and the manager is notified via
	// an unsolicited lease.ended (not a raw kill).
	b.SetSender(sender)
	if err := b.StopLease(context.Background(), "l1"); err != nil {
		t.Fatalf("StopLease: %v", err)
	}

	frames := sender.waitFor(t, 3)
	ended, ok := frames[2].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseEnded", frames[2])
	}
	if ended.LeaseID != "l1" || ended.Reason != "stopped" {
		t.Fatalf("lease.ended = %+v", ended)
	}
	fw.mu.Lock()
	hits := fw.deleteHits
	fw.mu.Unlock()
	if hits != 1 {
		t.Fatalf("DeleteContract hits = %d, want 1", hits)
	}
	if leases := b.ActiveLeases(); len(leases) != 0 {
		t.Fatalf("stopped lease should be dropped: %+v", leases)
	}
}

func TestBridgeStopLeaseUnknown(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	if err := b.StopLease(context.Background(), "nope"); err != ErrLeaseNotFound {
		t.Fatalf("StopLease(unknown) = %v, want ErrLeaseNotFound", err)
	}
}

func TestBridgeStopAllLeases(t *testing.T) {
	fw := &fakeWisp{}
	b, srv := newTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	for _, id := range []string{"l1", "l2"} {
		env, raw := mustRaw(t, tunnel.LeaseCreate{
			Envelope: tunnel.Envelope{Type: tunnel.TypeLeaseCreate, Rid: 1}, LeaseID: id,
		})
		b.HandleControl(sender, env, raw)
	}
	sender.waitFor(t, 4) // 2 leases × (accepted + ready)

	b.SetSender(sender)
	if n := b.StopAllLeases(context.Background()); n != 2 {
		t.Fatalf("StopAllLeases = %d, want 2", n)
	}
	if leases := b.ActiveLeases(); len(leases) != 0 {
		t.Fatalf("all leases should be dropped: %+v", leases)
	}
	fw.mu.Lock()
	hits := fw.deleteHits
	fw.mu.Unlock()
	if hits != 2 {
		t.Fatalf("DeleteContract hits = %d, want 2", hits)
	}
	// Two lease.ended frames were pushed upward, one per stopped lease.
	ended := 0
	for _, f := range sender.frames() {
		if _, ok := f.(tunnel.LeaseEnded); ok {
			ended++
		}
	}
	if ended != 2 {
		t.Fatalf("lease.ended frames = %d, want 2", ended)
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
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("failed lease should not be tracked: %+v", leases)
	}
}

func TestBridgeTTLExpiry(t *testing.T) {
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
	// gone (404) → lease.ended is pushed and the lease is dropped.
	b.SetSender(sender)
	b.checkExpiredLeases(context.Background())

	frames := sender.waitFor(t, 3)
	ended, ok := frames[2].(tunnel.LeaseEnded)
	if !ok {
		t.Fatalf("frame[2] = %T, want LeaseEnded", frames[2])
	}
	if ended.LeaseID != "l1" || ended.Reason != "expired" {
		t.Fatalf("lease.ended = %+v", ended)
	}
	if leases := b.Leases(); len(leases) != 0 {
		t.Fatalf("expired lease should be dropped: %+v", leases)
	}
}
