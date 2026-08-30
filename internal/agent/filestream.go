package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// fileStream is the agent side of one file.read stream: the response body of
// wisp's GET /contracts/{id}/files?path= piped back to Wisper as binary
// frames on channel 1 (stdout, the same channel streaming exec uses)
// tagged with the stream sid, governed by the SAME per-stream credit flow
// control as the interactive shell and streaming exec (§9). It reuses
// flowWindow verbatim: file-reads participate in the shared per-sid credit
// pool with no extra machinery.
//
// Output is UNIDIRECTIONAL (agent → Wisper): there is no stdin, so only the
// send window applies. The embedded *flowWindow is that send window; the
// file stream adds only the ctx cancel that unblocks the HTTP body read and
// its one-shot teardown.
type fileStream struct {
	sid    uint32
	sender FrameSender
	logger *slog.Logger
	onDone func() // removes the stream from the bridge map (called once)

	*flowWindow

	cancel    context.CancelFunc
	closeOnce sync.Once
}

func newFileStream(sid uint32, sender FrameSender, initialWindow int64, logger *slog.Logger, cancel context.CancelFunc, onDone func()) *fileStream {
	return &fileStream{
		sid:        sid,
		sender:     sender,
		logger:     logger,
		onDone:     onDone,
		flowWindow: newFlowWindow(initialWindow),
		cancel:     cancel,
	}
}

// sendOutput forwards a chunk on channel 1 (stdout) in window- and
// MaxPayload-bounded pieces, blocking on the send window rather than
// dropping bytes. It returns errStreamClosed if the stream is torn down
// while waiting for credit, or the send error on a transport failure.
func (s *fileStream) sendOutput(data []byte) error {
	for len(data) > 0 {
		n := s.acquire(len(data))
		if n == 0 {
			return errStreamClosed
		}
		frame := tunnel.BinaryFrame{Channel: tunnel.ChannelStdout, Sid: s.sid, Data: data[:n]}
		if err := s.sender.SendBinary(frame); err != nil {
			s.logger.Warn("file output send failed", "sid", s.sid, "error", err)
			return err
		}
		data = data[n:]
	}
	return nil
}

// addCredit replenishes the send window from a stream.credit. An over-grant
// past the window maximum is a flow violation that tears the stream down.
func (s *fileStream) addCredit(bytes int) {
	if s.credit(bytes) {
		s.logger.Warn("file stream credit over-grant", "sid", s.sid)
		s.fail("flow_violation")
	}
}

// shutdown performs the one-shot teardown common to every ending: it marks
// the send window closed (waking any blocked sender), cancels the wisp HTTP
// request (unblocking body.Read), and drops the stream from the bridge map.
// It returns true only for the first caller, so exactly one terminal frame
// is emitted even if the pump goroutine and a peer stream.close race.
func (s *fileStream) shutdown() bool {
	first := false
	s.closeOnce.Do(func() {
		first = true
		s.markClosed()
		if s.cancel != nil {
			s.cancel()
		}
		if s.onDone != nil {
			s.onDone()
		}
	})
	return first
}

// sendEof tears the stream down and reports file.eof on a clean end of body.
func (s *fileStream) sendEof() {
	if s.shutdown() {
		s.send(tunnel.NewFileEof(s.sid))
	}
}

// fail tears the stream down and reports stream.closed{reason} on a
// mid-stream failure (a wisp body read error or a flow violation).
func (s *fileStream) fail(reason string) {
	if s.shutdown() {
		s.send(tunnel.NewStreamClosed(s.sid, reason))
	}
}

// closeByPeer tears the stream down at Wisper's request (stream.close): it
// just cancels the wisp HTTP body read and drops the stream (no terminal
// frame, since Wisper asked for the close).
func (s *fileStream) closeByPeer() {
	s.shutdown()
}

func (s *fileStream) send(v any) {
	if err := s.sender.SendControl(v); err != nil {
		s.logger.Warn("file stream control send failed", "sid", s.sid, "error", err)
	}
}

// ---- Bridge file.read handler ---------------------------------------------

// handleFileRead resolves the lease to its wisp contract, calls wisp's
// GET /contracts/{id}/files?path=<Path>, answers file.opened{rid, sid, size}
// (size from Content-Length when present, else omitted), and pipes the body
// through the shared binary stream mechanics to file.eof. Errors map to the
// standard rid error frame: wisp 404 -> not_found, wisp 413 ->
// file_too_large, anything else -> wisp_error. An unknown lease surfaces as
// not_found so the manager sees a single "the file cannot be located" code
// rather than a bridge-internal state error. The whole file never resides in
// memory: we stream from the wisp body in MaxPayload-bounded chunks.
func (b *Bridge) handleFileRead(sender FrameSender, msg tunnel.FileRead) {
	b.mu.Lock()
	ls, ok := b.leases[msg.LeaseID]
	b.mu.Unlock()
	if !ok {
		b.logger.Warn("file.read for unknown lease", "leaseId", msg.LeaseID, "sid", msg.Sid)
		b.sendError(sender, msg.Rid, "not_found", "no such lease: "+msg.LeaseID)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	resp, err := b.wisp.GetFile(ctx, ls.contractID, ls.contractToken, msg.Path)
	if err != nil {
		cancel()
		b.logger.Warn("file.read wisp error", "leaseId", msg.LeaseID, "path", msg.Path, "error", err)
		b.sendError(sender, msg.Rid, fileErrorCode(err), err.Error())
		return
	}

	sid := msg.Sid
	var stream *fileStream
	stream = newFileStream(sid, sender, b.initialWindow(), b.logger, cancel, func() {
		_ = resp.Body.Close()
		b.mu.Lock()
		if b.files[sid] == stream {
			delete(b.files, sid)
		}
		b.mu.Unlock()
	})

	b.mu.Lock()
	if b.files == nil {
		b.files = make(map[uint32]*fileStream)
	}
	b.files[sid] = stream
	b.mu.Unlock()

	var size *int64
	if resp.SizeKnown {
		s := resp.Size
		size = &s
	}
	b.send(sender, tunnel.NewFileOpened(msg.Rid, sid, size))

	go pumpFileBody(stream, resp.Body)
}

// pumpFileBody streams body through stream in MaxPayload-bounded reads until
// EOF (clean end → file.eof) or a read error (torn stream / transport
// failure → stream.closed{reason}). It runs in its own goroutine so a slow
// or held wisp response never blocks the frame dispatcher.
func pumpFileBody(stream *fileStream, body io.ReadCloser) {
	buf := make([]byte, tunnel.MaxPayload)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if sendErr := stream.sendOutput(buf[:n]); sendErr != nil {
				// Stream torn down (peer stream.close, flow violation, or send
				// failure); shutdown is idempotent, so no extra frame here.
				return
			}
		}
		if err == nil {
			continue
		}
		if err == io.EOF {
			stream.sendEof()
			return
		}
		// A read failure with the stream already torn down (ctx cancel from
		// peer stream.close) is a no-op; shutdown is idempotent.
		if stream.isClosed() {
			return
		}
		stream.logger.Debug("file stream body read error", "sid", stream.sid, "error", err)
		stream.fail("wisp_error")
		return
	}
}

// fileErrorCode maps a wisp GetFile error to the tunnel error code. A wisp
// 404 (missing file, directory, or symlink) becomes "not_found"; a wisp 413
// (file exceeds the download cap) becomes "file_too_large"; anything else
// (transport failures, other non-2xx statuses) is "wisp_error".
func fileErrorCode(err error) string {
	var apiErr *wisp.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusNotFound:
			return "not_found"
		case http.StatusRequestEntityTooLarge:
			return "file_too_large"
		}
	}
	return "wisp_error"
}
