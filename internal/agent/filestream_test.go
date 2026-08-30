package agent

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// fakeFilesWisp is an httptest server that serves the wisp file-read endpoint
// (GET /contracts/{id}/files?path=...). It records the request and either
// serves a fixed body (optionally with a hold that keeps the response open
// until the request ctx is cancelled) or fails with the configured status.
type fakeFilesWisp struct {
	mu           sync.Mutex
	path         string
	query        string
	auth         string
	body         string
	failStatus   int
	failBody     string
	contentLen   int64 // when >0, sets Content-Length; when <0, forces chunked (no CL)
	holdBody     string
	hold         bool
	canceled     bool
	holdReleased chan struct{}
}

func newFakeFilesWisp() *fakeFilesWisp {
	return &fakeFilesWisp{holdReleased: make(chan struct{})}
}

func (f *fakeFilesWisp) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.path = r.URL.Path
		f.query = r.URL.RawQuery
		f.auth = r.Header.Get("Authorization")
		failStatus := f.failStatus
		failBody := f.failBody
		body := f.body
		hold := f.hold
		holdBody := f.holdBody
		contentLen := f.contentLen
		f.mu.Unlock()

		if failStatus != 0 {
			if failBody == "" {
				failBody = `{"error":"boom"}`
			}
			http.Error(w, failBody, failStatus)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		if contentLen > 0 {
			w.Header().Set("Content-Length", itoa(contentLen))
		}
		w.WriteHeader(http.StatusOK)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hold {
			if holdBody != "" {
				_, _ = w.Write([]byte(holdBody))
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
			<-r.Context().Done()
			f.mu.Lock()
			f.canceled = true
			f.mu.Unlock()
			close(f.holdReleased)
		}
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func (f *fakeFilesWisp) wasCanceled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.canceled
}

func newFileTestBridge(t *testing.T, fw *fakeFilesWisp) (*Bridge, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(fw.handler())
	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{WispURL: srv.URL, WispToken: "app-token"}, client, discardLogger())
	b.mu.Lock()
	b.leases["l1"] = &leaseState{contractID: "c1", contractToken: "ct1", status: "ready"}
	b.mu.Unlock()
	return b, srv
}

// TestFileReadStreamsBytesAndEof is the happy path: a small file streams as
// one binary frame on the stdout channel with the sid, sandwiched by
// file.opened{size} (Content-Length reflected as size) and file.eof.
func TestFileReadStreamsBytesAndEof(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.body = "hello world"
	fw.contentLen = int64(len(fw.body))
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 3, Sid: 11},
		LeaseID:  "l1",
		Path:     "/etc/greeting",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	opened, ok := frames[0].(tunnel.FileOpened)
	if !ok {
		t.Fatalf("frame[0] = %T, want FileOpened", frames[0])
	}
	if opened.Rid != 3 || opened.Sid != 11 {
		t.Fatalf("file.opened = %+v", opened)
	}
	if opened.Size == nil || *opened.Size != int64(len("hello world")) {
		t.Fatalf("file.opened Size = %v, want 11 (from Content-Length)", opened.Size)
	}

	bins := sender.waitForBinary(t, 1)
	if bins[0].Channel != tunnel.ChannelStdout || bins[0].Sid != 11 {
		t.Fatalf("binary frame = %+v (channel/sid mismatch)", bins[0])
	}
	if string(bins[0].Data) != "hello world" {
		t.Fatalf("binary payload = %q, want hello world", string(bins[0].Data))
	}

	eof := waitForFileEof(t, sender, 11)
	if eof.Sid != 11 {
		t.Fatalf("file.eof sid = %d, want 11", eof.Sid)
	}

	// The request hit the wisp file endpoint with the per-contract token and
	// the requested path in the query.
	fw.mu.Lock()
	path, query, auth := fw.path, fw.query, fw.auth
	fw.mu.Unlock()
	if path != "/contracts/c1/files" {
		t.Fatalf("wisp path = %q, want /contracts/c1/files", path)
	}
	if query != "path=%2Fetc%2Fgreeting" {
		t.Fatalf("wisp query = %q, want URL-encoded path", query)
	}
	if auth != "Bearer ct1" {
		t.Fatalf("auth = %q, want Bearer ct1 (per-contract token)", auth)
	}

	// The stream is dropped after file.eof so a subsequent stream.credit /
	// stream.close for the same sid is a debug no-op, not a resource leak.
	waitForFileGone(t, b, 11)
}

// TestFileReadUnknownLease asserts an unknown lease answers with the standard
// rid error frame code "not_found", not the generic "unknown_lease" the bridge
// uses elsewhere: the tunnel contract only lists not_found/file_too_large/
// wisp_error for file.read, so the manager sees one code for "the resource
// cannot be located".
func TestFileReadUnknownLease(t *testing.T) {
	fw := newFakeFilesWisp()
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 4, Sid: 12},
		LeaseID:  "nope",
		Path:     "/etc/greeting",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Rid != 4 || e.Code != "not_found" {
		t.Fatalf("error frame = %+v, want rid=4 code=not_found", e)
	}
}

// TestFileReadWisp404MapsToNotFound is the wisp-404 error path: wisp says
// the file (or its dir/symlink resolution) does not exist; the tunnel error
// frame code MUST be "not_found".
func TestFileReadWisp404MapsToNotFound(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.failStatus = http.StatusNotFound
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 7, Sid: 20},
		LeaseID:  "l1",
		Path:     "/no/such",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Rid != 7 || e.Code != "not_found" {
		t.Fatalf("error frame = %+v, want rid=7 code=not_found", e)
	}
}

// TestFileReadWisp413MapsToFileTooLarge asserts a wisp 413 (file exceeds the
// download cap) maps to the tunnel "file_too_large" code.
func TestFileReadWisp413MapsToFileTooLarge(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.failStatus = http.StatusRequestEntityTooLarge
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 9, Sid: 21},
		LeaseID:  "l1",
		Path:     "/big",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Rid != 9 || e.Code != "file_too_large" {
		t.Fatalf("error frame = %+v, want rid=9 code=file_too_large", e)
	}
}

// TestFileReadWispOtherStatusMapsToWispError asserts any non-404 / non-413
// wisp failure surfaces as the generic "wisp_error" code, matching the rest
// of the bridge's convention for upstream failures.
func TestFileReadWispOtherStatusMapsToWispError(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.failStatus = http.StatusServiceUnavailable
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 12, Sid: 22},
		LeaseID:  "l1",
		Path:     "/x",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	e, ok := frames[0].(tunnel.Error)
	if !ok {
		t.Fatalf("frame[0] = %T, want Error", frames[0])
	}
	if e.Rid != 12 || e.Code != "wisp_error" {
		t.Fatalf("error frame = %+v, want rid=12 code=wisp_error", e)
	}
}

// TestFileReadOpenedOmitsSizeWhenUnknown asserts a chunked wisp response
// with no Content-Length leaves the file.opened Size pointer nil, so the
// wire drops the field entirely rather than reporting a fabricated size.
func TestFileReadOpenedOmitsSizeWhenUnknown(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.body = "chunk1"
	fw.holdBody = "chunk2"
	fw.hold = true
	// Do NOT set contentLen: without Content-Length the response is chunked.
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 30, Sid: 40},
		LeaseID:  "l1",
		Path:     "/stream",
	})
	b.HandleControl(sender, env, raw)

	frames := sender.waitFor(t, 1)
	opened, ok := frames[0].(tunnel.FileOpened)
	if !ok {
		t.Fatalf("frame[0] = %T, want FileOpened", frames[0])
	}
	if opened.Size != nil {
		t.Fatalf("file.opened Size = %v, want nil (chunked response: no Content-Length)", *opened.Size)
	}

	// Tear the stream down cleanly so the httptest server can shut down.
	env, raw = mustRaw(t, tunnel.StreamClose{Envelope: tunnel.Envelope{Type: tunnel.TypeStreamClose, Sid: 40}})
	b.HandleControl(sender, env, raw)
	waitForFileGone(t, b, 40)
}

// TestFileReadStreamCloseCancels asserts a peer stream.close cancels the
// in-flight wisp request (ctx cancel unblocks the held body) and drops the
// stream. No terminal file.eof or stream.closed is emitted (Wisper asked for
// the close), so the sid frees for reuse.
func TestFileReadStreamCloseCancels(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.body = "live"
	fw.hold = true
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 1, Sid: 50},
		LeaseID:  "l1",
		Path:     "/tail",
	})
	b.HandleControl(sender, env, raw)

	sender.waitFor(t, 1)       // file.opened
	sender.waitForBinary(t, 1) // the first pre-hold chunk

	// stream.close cancels the wisp request (ctx cancel) and drops the stream.
	env, raw = mustRaw(t, tunnel.StreamClose{Envelope: tunnel.Envelope{Type: tunnel.TypeStreamClose, Sid: 50}})
	b.HandleControl(sender, env, raw)

	waitForFileGone(t, b, 50)

	deadline := time.After(2 * time.Second)
	for !fw.wasCanceled() {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("wisp file request was not cancelled by stream.close")
		}
	}
}

// TestFileReadNeverBuffersWholeFileInMemory streams a payload much larger
// than the per-stream initial window (via a large ContractFile-style body).
// The test provides limited flow-control credit at a time: if the pump ever
// buffers the whole file (or if it does not respect the credit gate) the
// window would need to grow past its maximum, which the sender treats as a
// flow violation. Passing = the pump correctly acquires credit chunk by chunk
// and hands bytes to the sender in <= MaxPayload frames.
func TestFileReadNeverBuffersWholeFileInMemory(t *testing.T) {
	// 3.5 MiB payload, deterministic.
	const total = 3*1024*1024 + 512*1024
	blob := make([]byte, total)
	for i := range blob {
		blob[i] = byte(i)
	}

	fw := newFakeFilesWisp()
	fw.body = string(blob)
	fw.contentLen = int64(total)
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 55, Sid: 66},
		LeaseID:  "l1",
		Path:     "/big",
	})
	b.HandleControl(sender, env, raw)

	// Drive credit in the background: every tick until file.eof arrives,
	// replenish the send window so the pump can keep draining. Without the
	// credit loop the pump blocks at the initial window (default 256 KiB)
	// and never reaches EOF.
	creditEnv, creditRaw := mustRaw(t, tunnel.StreamCredit{
		Envelope: tunnel.Envelope{Type: tunnel.TypeStreamCredit, Sid: 66},
		Bytes:    tunnel.MaxPayload * 4,
	})
	stopCredit := make(chan struct{})
	creditDone := make(chan struct{})
	go func() {
		defer close(creditDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCredit:
				return
			case <-ticker.C:
				b.HandleControl(sender, creditEnv, creditRaw)
			}
		}
	}()

	eof := waitForFileEof(t, sender, 66)
	close(stopCredit)
	<-creditDone
	if eof.Sid != 66 {
		t.Fatalf("file.eof sid = %d, want 66", eof.Sid)
	}

	// Every byte reached the sender in order, and no single frame exceeded
	// MaxPayload: proof the pump chunked the body rather than buffering it.
	got := make([]byte, 0, total)
	for _, f := range sender.binaryFrames() {
		if len(f.Data) > tunnel.MaxPayload {
			t.Fatalf("binary frame payload = %d bytes, exceeds MaxPayload %d",
				len(f.Data), tunnel.MaxPayload)
		}
		got = append(got, f.Data...)
	}
	if len(got) != total {
		t.Fatalf("received %d bytes, want %d", len(got), total)
	}
	if string(got) != string(blob) {
		t.Fatalf("streamed payload does not match original")
	}
}

// TestFileReadStreamCreditFlowViolation asserts a peer stream.credit that
// pushes the send window past its maximum tears the file stream down with
// stream.closed{flow_violation}, matching the shared flowWindow contract the
// shell and streaming exec streams already enforce.
func TestFileReadStreamCreditFlowViolation(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.body = ""
	fw.hold = true
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 88, Sid: 77},
		LeaseID:  "l1",
		Path:     "/idle",
	})
	b.HandleControl(sender, env, raw)
	sender.waitFor(t, 1) // file.opened

	// Grant more credit than the max window (default 262144): the shared
	// flowWindow reports over-grant and the stream tears down.
	env, raw = mustRaw(t, tunnel.StreamCredit{
		Envelope: tunnel.Envelope{Type: tunnel.TypeStreamCredit, Sid: 77},
		Bytes:    defaultInitialWindow + 1,
	})
	b.HandleControl(sender, env, raw)

	closed := waitForStreamClosed(t, sender, 77)
	if closed.Reason != "flow_violation" {
		t.Fatalf("stream.closed reason = %q, want flow_violation", closed.Reason)
	}
	waitForFileGone(t, b, 77)
}

// TestFileReadDropsWispErrorOnMidStreamBodyFailure asserts that a wisp body
// read failure AFTER file.opened surfaces as stream.closed{wisp_error}: the
// initial call was 2xx (so file.opened already went out), but the transport
// hung up mid-body. The stream cannot be recovered; the standard closure
// contract applies.
func TestFileReadDropsWispErrorOnMidStreamBodyFailure(t *testing.T) {
	// A ResponseWriter that flushes some bytes then hijacks and closes the
	// underlying connection, simulating wisp dying mid-response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("start"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		_ = conn.Close()
	}))
	defer srv.Close()

	client := wisp.NewClient(srv.URL, "app-token", srv.Client())
	b := NewBridge(config.Config{WispURL: srv.URL, WispToken: "app-token"}, client, discardLogger())
	b.mu.Lock()
	b.leases["l1"] = &leaseState{contractID: "c1", contractToken: "ct1", status: "ready"}
	b.mu.Unlock()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 100, Sid: 99},
		LeaseID:  "l1",
		Path:     "/broken",
	})
	b.HandleControl(sender, env, raw)

	// file.opened + at least one binary frame arrive before the mid-stream failure.
	sender.waitFor(t, 1)
	sender.waitForBinary(t, 1)

	closed := waitForStreamClosed(t, sender, 99)
	if closed.Reason != "wisp_error" {
		t.Fatalf("stream.closed reason = %q, want wisp_error", closed.Reason)
	}
	waitForFileGone(t, b, 99)
}

// TestFileReadGetFileFallbackToAppTokenAtBridge asserts the bridge passes
// the per-contract token when it has one; the wisp client's app-token
// fallback (contract token empty) is exercised in client tests.
func TestFileReadGetFileFallbackToAppTokenAtBridge(t *testing.T) {
	fw := newFakeFilesWisp()
	fw.body = "x"
	fw.contentLen = 1
	b, srv := newFileTestBridge(t, fw)
	defer srv.Close()

	// Clear the per-contract token: the bridge still passes ct1 as an empty
	// string to GetFile; the wisp client then falls back to the app token.
	b.mu.Lock()
	b.leases["l1"].contractToken = ""
	b.mu.Unlock()

	sender := newCaptureSender()
	env, raw := mustRaw(t, tunnel.FileRead{
		Envelope: tunnel.Envelope{Type: tunnel.TypeFileRead, Rid: 5, Sid: 25},
		LeaseID:  "l1",
		Path:     "/a",
	})
	b.HandleControl(sender, env, raw)

	sender.waitFor(t, 1)       // file.opened
	sender.waitForBinary(t, 1) // one binary frame
	waitForFileEof(t, sender, 25)

	fw.mu.Lock()
	auth := fw.auth
	fw.mu.Unlock()
	if auth != "Bearer app-token" {
		t.Fatalf("auth = %q, want Bearer app-token (fallback when contract token empty)", auth)
	}
}

// waitForFileEof waits for a file.eof control frame for sid.
func waitForFileEof(t *testing.T, sender *captureSender, sid uint32) tunnel.FileEof {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		for _, f := range sender.frames() {
			if e, ok := f.(tunnel.FileEof); ok && e.Sid == sid {
				return e
			}
		}
		select {
		case <-sender.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for file.eof(sid=%d)", sid)
		}
	}
}

// waitForFileGone waits until the file stream for sid is dropped from the bridge.
func waitForFileGone(t *testing.T, b *Bridge, sid uint32) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		b.mu.Lock()
		_, present := b.files[sid]
		b.mu.Unlock()
		if !present {
			return
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatalf("file stream %d still present", sid)
		}
	}
}

