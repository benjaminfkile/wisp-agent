package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// binaryFrames returns a copy of the captured binary frames.
func (s *captureSender) binaryFrames() []tunnel.BinaryFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tunnel.BinaryFrame, len(s.binary))
	copy(out, s.binary)
	return out
}

// waitForBinary blocks until at least n binary frames have been captured.
func (s *captureSender) waitForBinary(t *testing.T, n int) []tunnel.BinaryFrame {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		if f := s.binaryFrames(); len(f) >= n {
			return f
		}
		select {
		case <-s.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for %d binary frames, got %d", n, len(s.binaryFrames()))
		}
	}
}

// fakeShellWisp is an httptest server that upgrades /contracts/{id}/shell to a
// WebSocket and echoes received binary messages back. It records the ?token=
// used to authenticate the shell.
type fakeShellWisp struct {
	mu       sync.Mutex
	gotToken string
	gotPath  string
	conns    []*websocket.Conn
}

func (f *fakeShellWisp) handler() http.HandlerFunc {
	up := websocket.Upgrader{}
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.gotToken = r.URL.Query().Get("token")
		f.gotPath = r.URL.Path
		f.mu.Unlock()

		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns = append(f.conns, ws)
		f.mu.Unlock()

		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				_ = ws.Close()
				return
			}
			if mt != websocket.BinaryMessage {
				continue
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, data); err != nil {
				_ = ws.Close()
				return
			}
		}
	}
}

func (f *fakeShellWisp) token() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gotToken
}

// newShellTestBridge builds a Bridge whose wisp client points at an echo shell
// server, with lease "l1" pre-seeded to contract "c1"/token "ct1".
func newShellTestBridge(t *testing.T) (*Bridge, *fakeShellWisp, *httptest.Server) {
	t.Helper()
	fs := &fakeShellWisp{}
	srv := httptest.NewServer(fs.handler())
	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{WispURL: srv.URL, WispToken: "app-token"}, client, discardLogger())
	b.SetInitialWindow(0) // exercise the default window path
	b.mu.Lock()
	b.leases["l1"] = &leaseState{contractID: "c1", contractToken: "ct1", status: "ready"}
	b.mu.Unlock()
	return b, fs, srv
}

func TestShellOpenEchoAndCredit(t *testing.T) {
	b, fs, srv := newShellTestBridge(t)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ShellOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeShellOpen, Rid: 5, Sid: 42},
		LeaseID:  "l1",
		Cols:     80,
		Rows:     24,
	})
	b.HandleControl(sender, env, raw)

	// shell.opened confirms the dial.
	frames := sender.waitFor(t, 1)
	opened, ok := frames[0].(tunnel.ShellOpened)
	if !ok {
		t.Fatalf("frame[0] = %T, want ShellOpened", frames[0])
	}
	if opened.Rid != 5 || opened.Sid != 42 {
		t.Fatalf("shell.opened = %+v", opened)
	}
	if tok := fs.token(); tok != "ct1" {
		t.Fatalf("shell dialed with token %q, want ct1", tok)
	}

	// stdin bytes are written to wisp and echoed back as stdout on the sid.
	b.HandleBinary(sender, tunnel.BinaryFrame{Channel: tunnel.ChannelStdin, Sid: 42, Data: []byte("hello")})

	bins := sender.waitForBinary(t, 1)
	if bins[0].Channel != tunnel.ChannelStdout || bins[0].Sid != 42 || string(bins[0].Data) != "hello" {
		t.Fatalf("stdout frame = %+v (data %q)", bins[0], string(bins[0].Data))
	}

	// Draining stdin into the PTY emits a batched stream.credit for the sid.
	var credit *tunnel.StreamCredit
	deadline := time.After(2 * time.Second)
	for credit == nil {
		for _, f := range sender.frames() {
			if c, ok := f.(tunnel.StreamCredit); ok {
				cc := c
				credit = &cc
			}
		}
		if credit != nil {
			break
		}
		select {
		case <-sender.ch:
		case <-deadline:
			t.Fatalf("no stream.credit emitted for drained stdin")
		}
	}
	if credit.Sid != 42 || credit.Bytes != len("hello") {
		t.Fatalf("stream.credit = %+v, want sid 42 bytes 5", *credit)
	}

	// stream.close tears the wisp shell down and reports stream.closed{closed}.
	env, raw = mustRaw(t, tunnel.StreamClose{Envelope: tunnel.Envelope{Type: tunnel.TypeStreamClose, Sid: 42}})
	b.HandleControl(sender, env, raw)

	closed := waitForStreamClosed(t, sender, 42)
	if closed.Reason != "closed" {
		t.Fatalf("stream.closed reason = %q, want closed", closed.Reason)
	}

	// The stream is dropped from the bridge map.
	b.mu.Lock()
	_, present := b.shells[42]
	b.mu.Unlock()
	if present {
		t.Fatalf("stream 42 still present after close")
	}
}

func TestShellOpenUnknownLease(t *testing.T) {
	b, _, srv := newShellTestBridge(t)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ShellOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeShellOpen, Rid: 1, Sid: 7},
		LeaseID:  "nope",
	})
	b.HandleControl(sender, env, raw)

	closed := waitForStreamClosed(t, sender, 7)
	if closed.Reason != "open_failed" {
		t.Fatalf("stream.closed reason = %q, want open_failed", closed.Reason)
	}
}

func TestShellWispEOF(t *testing.T) {
	b, fs, srv := newShellTestBridge(t)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ShellOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeShellOpen, Rid: 1, Sid: 9},
		LeaseID:  "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 1) // shell.opened

	// Close the wisp side; the stdout pump sees EOF and reports stream.closed{eof}.
	fs.mu.Lock()
	for _, c := range fs.conns {
		_ = c.Close()
	}
	fs.mu.Unlock()

	closed := waitForStreamClosed(t, sender, 9)
	if closed.Reason != "eof" {
		t.Fatalf("stream.closed reason = %q, want eof", closed.Reason)
	}
}

func TestShellResizeNoOp(t *testing.T) {
	b, _, srv := newShellTestBridge(t)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.ShellOpen{
		Envelope: tunnel.Envelope{Type: tunnel.TypeShellOpen, Rid: 1, Sid: 3},
		LeaseID:  "l1",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 1)

	// resize is a logged no-op (wisp has no resize control); it must not error or
	// tear the stream down.
	env, raw = mustRaw(t, tunnel.ShellResize{
		Envelope: tunnel.Envelope{Type: tunnel.TypeShellResize, Sid: 3},
		Cols:     120, Rows: 40,
	})
	b.HandleControl(sender, env, raw)

	b.mu.Lock()
	_, present := b.shells[3]
	b.mu.Unlock()
	if !present {
		t.Fatalf("resize should not tear the stream down")
	}
}

// TestShellFlowControl exercises the send-window credit logic directly: it blocks
// at 0, resumes on credit, and closes on over-grant.
func TestShellFlowControl(t *testing.T) {
	// A real (echoing) wisp shell conn so closeWithReason can Close() it.
	fs := &fakeShellWisp{}
	srv := httptest.NewServer(fs.handler())
	defer srv.Close()
	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	shell, err := client.DialShell(context.Background(), "c1", "ct1")
	if err != nil {
		t.Fatalf("DialShell: %v", err)
	}

	sender := newCaptureSender()
	s := newShellStream(1, shell, sender, 4, discardLogger(), nil)

	// Reserve the whole window.
	if n := s.acquireWindow(4); n != 4 {
		t.Fatalf("acquireWindow(4) = %d, want 4", n)
	}

	// A further acquire blocks until credit arrives.
	got := make(chan int, 1)
	go func() { got <- s.acquireWindow(2) }()
	select {
	case n := <-got:
		t.Fatalf("acquireWindow returned %d while window was 0; expected block", n)
	case <-time.After(50 * time.Millisecond):
	}

	s.addCredit(3) // window 0 -> 3
	select {
	case n := <-got:
		if n != 2 {
			t.Fatalf("acquireWindow after credit = %d, want 2", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("acquireWindow did not resume after credit")
	}

	// Over-grant: pushing the window past its max is a flow violation.
	s.addCredit(100) // window 1 -> 101 > max 4
	closed := waitForStreamClosed(t, sender, 1)
	if closed.Reason != "flow_violation" {
		t.Fatalf("stream.closed reason = %q, want flow_violation", closed.Reason)
	}
}

// waitForStreamClosed waits for a stream.closed control frame for sid.
func waitForStreamClosed(t *testing.T, sender *captureSender, sid uint32) tunnel.StreamClosed {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		for _, f := range sender.frames() {
			if c, ok := f.(tunnel.StreamClosed); ok && c.Sid == sid {
				return c
			}
		}
		select {
		case <-sender.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for stream.closed(sid=%d)", sid)
		}
	}
}
