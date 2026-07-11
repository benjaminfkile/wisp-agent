package agent

import (
	"context"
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

// fakeExecWisp is an httptest server that serves the wisp streaming-exec SSE
// endpoint. It records the request and emits a fixed SSE body; when hold is set
// it keeps the response open after the body until the request context is
// cancelled (used to exercise stream.close → ctx cancel).
type fakeExecWisp struct {
	mu       sync.Mutex
	path     string
	query    string
	auth     string
	body     string
	canceled bool

	sse  string
	hold bool
}

func (f *fakeExecWisp) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.path = r.URL.Path
		f.query = r.URL.RawQuery
		f.auth = r.Header.Get("Authorization")
		f.body = string(reqBody)
		hold := f.hold
		sse := f.sse
		f.mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for _, frame := range strings.SplitAfter(sse, "\n\n") {
			if frame == "" {
				continue
			}
			_, _ = w.Write([]byte(frame))
			if fl != nil {
				fl.Flush()
			}
		}
		if hold {
			<-r.Context().Done()
			f.mu.Lock()
			f.canceled = true
			f.mu.Unlock()
		}
	}
}

func (f *fakeExecWisp) wasCanceled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.canceled
}

// newExecTestBridge builds a Bridge whose wisp client points at fw, with lease
// "l1" pre-seeded to contract "c1"/token "ct1".
func newExecTestBridge(t *testing.T, fw *fakeExecWisp) (*Bridge, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(fw.handler())
	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{WispURL: srv.URL, WispToken: "app-token"}, client, discardLogger())
	b.mu.Lock()
	b.leases["l1"] = &leaseState{contractID: "c1", contractToken: "ct1", status: "ready"}
	b.mu.Unlock()
	return b, srv
}

func TestExecOpenStreamsChunksAndExit(t *testing.T) {
	fw := &fakeExecWisp{
		sse: "event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"out1\"}\n\n" +
			"event: chunk\ndata: {\"stream\":\"stderr\",\"data\":\"err1\"}\n\n" +
			"event: exit\ndata: {\"exit_code\":5}\n\n",
	}
	b, srv := newExecTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ExecOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecOpen, Rid: 8, Sid: 21},
		LeaseID:  "l1",
		Command:  "run it",
	})
	b.HandleControl(sender, env, raw)

	// exec.opened confirms the stream started, carrying rid+sid.
	frames := sender.waitFor(t, 1)
	opened, ok := frames[0].(tunnel.ExecOpened)
	if !ok {
		t.Fatalf("frame[0] = %T, want ExecOpened", frames[0])
	}
	if opened.Rid != 8 || opened.Sid != 21 {
		t.Fatalf("exec.opened = %+v", opened)
	}

	// The two chunks arrive as binary frames on the right channels with the right
	// bytes, tagged with the sid.
	bins := sender.waitForBinary(t, 2)
	if bins[0].Channel != tunnel.ChannelStdout || bins[0].Sid != 21 || string(bins[0].Data) != "out1" {
		t.Fatalf("stdout frame = %+v (data %q)", bins[0], string(bins[0].Data))
	}
	if bins[1].Channel != tunnel.ChannelStderr || bins[1].Sid != 21 || string(bins[1].Data) != "err1" {
		t.Fatalf("stderr frame = %+v (data %q)", bins[1], string(bins[1].Data))
	}

	// exec.exit carries the command's exit code and terminates the stream.
	exit := waitForExecExit(t, sender, 21)
	if exit.ExitCode != 5 {
		t.Fatalf("exec.exit code = %d, want 5", exit.ExitCode)
	}

	// The streaming endpoint was called with the per-contract token + command.
	fw.mu.Lock()
	path, query, auth, body := fw.path, fw.query, fw.auth, fw.body
	fw.mu.Unlock()
	if path != "/contracts/c1/exec" || query != "stream=1" {
		t.Fatalf("streaming endpoint = %s?%s", path, query)
	}
	if auth != "Bearer ct1" {
		t.Fatalf("auth = %q, want Bearer ct1", auth)
	}
	if !strings.Contains(body, `"command":"run it"`) {
		t.Fatalf("body = %q", body)
	}

	// The stream is dropped once it exits.
	waitForExecGone(t, b, 21)
}

func TestExecOpenUnknownLease(t *testing.T) {
	fw := &fakeExecWisp{}
	b, srv := newExecTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ExecOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecOpen, Rid: 2, Sid: 30},
		LeaseID:  "nope",
		Command:  "x",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Code != "unknown_lease" || e.Rid != 2 {
		t.Fatalf("error frame = %+v", e)
	}
}

func TestExecOpenSSEError(t *testing.T) {
	fw := &fakeExecWisp{
		sse: "event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"partial\"}\n\n" +
			"event: error\ndata: {\"error\":\"boom\"}\n\n",
	}
	b, srv := newExecTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ExecOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecOpen, Rid: 1, Sid: 40},
		LeaseID:  "l1",
		Command:  "x",
	})
	b.HandleControl(sender, env, raw)

	// A wisp SSE error tears the stream down with stream.closed{exec_error}.
	closed := waitForStreamClosed(t, sender, 40)
	if closed.Reason != "exec_error" {
		t.Fatalf("stream.closed reason = %q, want exec_error", closed.Reason)
	}
	waitForExecGone(t, b, 40)
}

func TestExecOpenStreamCloseCancels(t *testing.T) {
	fw := &fakeExecWisp{
		sse:  "event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"live\"}\n\n",
		hold: true, // keep the response open until ctx cancel
	}
	b, srv := newExecTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ExecOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeExecOpen, Rid: 1, Sid: 50},
		LeaseID:  "l1",
		Command:  "tail -f",
	})
	b.HandleControl(sender, env, raw)

	sender.waitFor(t, 1)       // exec.opened
	sender.waitForBinary(t, 1) // first live chunk

	// stream.close cancels the wisp exec (ctx cancel) and drops the stream.
	env, raw = mustRaw(t, tunnel.StreamClose{Envelope: tunnel.Envelope{Type: tunnel.TypeStreamClose, Sid: 50}})
	b.HandleControl(sender, env, raw)

	waitForExecGone(t, b, 50)

	deadline := time.After(2 * time.Second)
	for !fw.wasCanceled() {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("wisp exec request was not cancelled by stream.close")
		}
	}
}

// TestExecFlowControl exercises the streaming-exec send window directly: it blocks
// at 0, resumes on credit, and reports flow_violation on over-grant. This is the
// same shared flowWindow used by the shell (no reimplementation).
func TestExecFlowControl(t *testing.T) {
	sender := newCaptureSender()
	_, cancel := context.WithCancel(context.Background())
	s := newExecStream(1, sender, 4, discardLogger(), cancel, nil)

	// Reserve the whole window, then a further acquire blocks until credit arrives.
	if n := s.acquire(4); n != 4 {
		t.Fatalf("acquire(4) = %d, want 4", n)
	}
	got := make(chan int, 1)
	go func() { got <- s.acquire(2) }()
	select {
	case n := <-got:
		t.Fatalf("acquire returned %d while window was 0; expected block", n)
	case <-time.After(50 * time.Millisecond):
	}

	s.addCredit(3) // window 0 -> 3
	select {
	case n := <-got:
		if n != 2 {
			t.Fatalf("acquire after credit = %d, want 2", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("acquire did not resume after credit")
	}

	// Over-grant past the maximum is a flow violation.
	s.addCredit(100) // window 1 -> 101 > max 4
	closed := waitForStreamClosed(t, sender, 1)
	if closed.Reason != "flow_violation" {
		t.Fatalf("stream.closed reason = %q, want flow_violation", closed.Reason)
	}
}

// waitForExecExit waits for an exec.exit control frame for sid.
func waitForExecExit(t *testing.T, sender *captureSender, sid uint32) tunnel.ExecExit {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		for _, f := range sender.frames() {
			if e, ok := f.(tunnel.ExecExit); ok && e.Sid == sid {
				return e
			}
		}
		select {
		case <-sender.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for exec.exit(sid=%d)", sid)
		}
	}
}

// waitForExecGone waits until the exec stream for sid is dropped from the bridge.
func waitForExecGone(t *testing.T, b *Bridge, sid uint32) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		b.mu.Lock()
		_, present := b.execs[sid]
		b.mu.Unlock()
		if !present {
			return
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatalf("exec stream %d still present", sid)
		}
	}
}
