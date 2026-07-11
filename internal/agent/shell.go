package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// errStreamClosed is returned by send paths when the stream has been torn down.
var errStreamClosed = errors.New("agent: shell stream closed")

// Shell / stream flow-control tuning (docs/TUNNEL.md §9).
const (
	// defaultInitialWindow is the per-stream send window used when the hello.ack
	// does not advertise one. It matches the Wisper server's default (262144).
	defaultInitialWindow = 262144
	// shellStdinQueue bounds the per-stream inbound stdin buffer.
	shellStdinQueue = 64
)

// shellStream is the agent side of one interactive-shell stream: a wisp shell
// WebSocket plus the per-sid credit flow control that governs it (§9).
//
// Two directions, two windows:
//   - stdout (agent → Wisper): sendWindow is how many bytes the agent may still
//     send before Wisper grants more. Each stdout frame decrements it; at 0 the
//     stdout pump BLOCKS (it stops reading the PTY) until a stream.credit
//     replenishes it. sendWindow must never exceed maxWindow — a peer grant that
//     pushes it over means Wisper over-granted, a flow violation.
//   - stdin (Wisper → agent): as stdin bytes are drained into the PTY the agent
//     emits stream.credit{bytes} (batched) to replenish Wisper's send window.
type shellStream struct {
	sid    uint32
	shell  *wisp.ShellConn
	sender FrameSender
	logger *slog.Logger
	onDone func() // removes the stream from the bridge map (called once)

	// send window (stdout direction), guarded by mu + signalled via cond.
	mu         sync.Mutex
	cond       *sync.Cond
	sendWindow int64
	maxWindow  int64
	closed     bool

	// stdin plumbing: HandleBinary enqueues chunks; stdinPump drains them into
	// the wisp shell and grants credit.
	stdin chan []byte
	// done is closed when the stream is torn down.
	done chan struct{}

	// pending stdin credit accumulated between flushes (batched).
	creditMu      sync.Mutex
	pendingCredit int

	closeOnce sync.Once
}

func newShellStream(sid uint32, shell *wisp.ShellConn, sender FrameSender, initialWindow int64, logger *slog.Logger, onDone func()) *shellStream {
	if initialWindow <= 0 {
		initialWindow = defaultInitialWindow
	}
	s := &shellStream{
		sid:        sid,
		shell:      shell,
		sender:     sender,
		logger:     logger,
		onDone:     onDone,
		sendWindow: initialWindow,
		maxWindow:  initialWindow,
		stdin:      make(chan []byte, shellStdinQueue),
		done:       make(chan struct{}),
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// start launches the two pumps for the stream.
func (s *shellStream) start() {
	go s.stdoutPump()
	go s.stdinPump()
}

// stdoutPump reads PTY output from the wisp shell and forwards it to Wisper as
// stdout binary frames, respecting the send window. When the shell closes it
// tears the stream down with reason "eof".
func (s *shellStream) stdoutPump() {
	for {
		data, err := s.shell.ReadBinary()
		if err != nil {
			// The wisp shell WS closed: the shell exited (or was closed by our own
			// teardown, in which case closeWithReason is a no-op after the first).
			s.closeWithReason("eof")
			return
		}
		if len(data) == 0 {
			continue
		}
		if err := s.sendStdout(data); err != nil {
			// Stream is closing (window drained + close, or send failure).
			return
		}
	}
}

// sendStdout forwards data to Wisper in window- and MaxPayload-bounded chunks,
// blocking on the send window rather than dropping bytes.
func (s *shellStream) sendStdout(data []byte) error {
	for len(data) > 0 {
		n := s.acquireWindow(len(data))
		if n == 0 {
			return errStreamClosed
		}
		frame := tunnel.BinaryFrame{Channel: tunnel.ChannelStdout, Sid: s.sid, Data: data[:n]}
		if err := s.sender.SendBinary(frame); err != nil {
			s.logger.Warn("shell stdout send failed", "sid", s.sid, "error", err)
			s.closeWithReason("eof")
			return err
		}
		data = data[n:]
	}
	return nil
}

// acquireWindow blocks until send credit is available, then reserves up to want
// bytes (capped by the window and MaxPayload) and returns the amount reserved. It
// returns 0 if the stream is closed while waiting.
func (s *shellStream) acquireWindow(want int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.sendWindow <= 0 && !s.closed {
		s.cond.Wait()
	}
	if s.closed {
		return 0
	}
	n := int64(want)
	if n > s.sendWindow {
		n = s.sendWindow
	}
	if n > tunnel.MaxPayload {
		n = tunnel.MaxPayload
	}
	s.sendWindow -= n
	return int(n)
}

// addCredit replenishes the send window from a stream.credit. An over-grant that
// would push the window past its maximum means Wisper granted credit for bytes it
// never received: a flow violation, which closes the stream.
func (s *shellStream) addCredit(bytes int) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.sendWindow += int64(bytes)
	over := s.sendWindow > s.maxWindow
	s.mu.Unlock()

	if over {
		s.logger.Warn("shell stream credit over-grant", "sid", s.sid)
		s.closeWithReason("flow_violation")
		return
	}
	s.cond.Broadcast()
}

// enqueueStdin routes an inbound stdin chunk to the stdin pump. The chunk is
// copied because the caller's buffer aliases the read frame. Never drops: if the
// queue is full it blocks (which back-pressures the tunnel read pump, and Wisper
// is itself credit-limited by us).
func (s *shellStream) enqueueStdin(data []byte) {
	buf := make([]byte, len(data))
	copy(buf, data)
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	select {
	case s.stdin <- buf:
	case <-s.doneCh():
	}
}

// stdinPump drains queued stdin into the wisp shell and grants credit as it goes,
// batching credit while more chunks are already queued.
func (s *shellStream) stdinPump() {
	done := s.doneCh()
	for {
		select {
		case <-done:
			return
		case chunk := <-s.stdin:
			if err := s.shell.WriteBinary(chunk); err != nil {
				s.logger.Warn("shell stdin write failed", "sid", s.sid, "error", err)
				s.closeWithReason("eof")
				return
			}
			s.accumulateCredit(len(chunk))
			// Flush the accumulated credit once the queue drains, so a burst of
			// stdin chunks yields a single batched stream.credit.
			if len(s.stdin) == 0 {
				s.flushCredit()
			}
		}
	}
}

func (s *shellStream) accumulateCredit(n int) {
	s.creditMu.Lock()
	s.pendingCredit += n
	s.creditMu.Unlock()
}

// flushCredit emits a batched stream.credit for the bytes drained since the last
// flush.
func (s *shellStream) flushCredit() {
	s.creditMu.Lock()
	n := s.pendingCredit
	s.pendingCredit = 0
	s.creditMu.Unlock()
	if n <= 0 {
		return
	}
	if err := s.sender.SendControl(tunnel.NewStreamCredit(s.sid, n)); err != nil {
		s.logger.Warn("shell stream.credit send failed", "sid", s.sid, "error", err)
	}
}

// doneCh returns a channel closed when the stream is torn down.
func (s *shellStream) doneCh() <-chan struct{} { return s.done }

// closeWithReason tears the stream down exactly once: it marks the stream closed,
// wakes any waiter on the send window, closes the wisp shell WS, removes the
// stream from the bridge map, and reports stream.closed{reason} to Wisper.
func (s *shellStream) closeWithReason(reason string) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.done)
		s.mu.Unlock()
		s.cond.Broadcast()

		_ = s.shell.Close()
		if s.onDone != nil {
			s.onDone()
		}
		if err := s.sender.SendControl(tunnel.NewStreamClosed(s.sid, reason)); err != nil {
			s.logger.Warn("shell stream.closed send failed", "sid", s.sid, "reason", reason, "error", err)
		}
	})
}

// ---- Bridge shell handlers -------------------------------------------------

// handleShellOpen opens the wisp shell WebSocket for the lease's contract, starts
// the PTY pumps, and confirms with shell.opened. A missing lease or a dial
// failure yields stream.closed{open_failed}.
func (b *Bridge) handleShellOpen(sender FrameSender, msg tunnel.ShellOpen) {
	b.mu.Lock()
	ls, ok := b.leases[msg.LeaseID]
	b.mu.Unlock()
	if !ok {
		b.logger.Warn("shell.open for unknown lease", "leaseId", msg.LeaseID, "sid", msg.Sid)
		b.send(sender, tunnel.NewStreamClosed(msg.Sid, "open_failed"))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), wispCreateTimeout)
	defer cancel()
	shell, err := b.wisp.DialShell(ctx, ls.contractID, ls.contractToken)
	if err != nil {
		b.logger.Warn("shell.open dial failed", "leaseId", msg.LeaseID, "sid", msg.Sid, "error", err)
		b.send(sender, tunnel.NewStreamClosed(msg.Sid, "open_failed"))
		return
	}

	sid := msg.Sid
	var stream *shellStream
	stream = newShellStream(sid, shell, sender, b.initialWindow(), b.logger, func() {
		b.mu.Lock()
		if b.shells[sid] == stream {
			delete(b.shells, sid)
		}
		b.mu.Unlock()
	})

	b.mu.Lock()
	if b.shells == nil {
		b.shells = make(map[uint32]*shellStream)
	}
	// wisp lacks a terminal-resize control today, so shell.open's cols/rows are
	// advisory only; the PTY keeps its default size (a wisp limitation).
	b.shells[sid] = stream
	b.mu.Unlock()

	stream.start()
	b.send(sender, tunnel.NewShellOpened(msg.Rid, sid))
}

// handleShellResize forwards a terminal resize. wisp currently exposes no resize
// control on its shell WebSocket, so this is a logged no-op: the PTY keeps its
// default size. That is a wisp limitation, not a bug — when wisp gains a resize
// control this becomes a forward.
func (b *Bridge) handleShellResize(msg tunnel.ShellResize) {
	b.mu.Lock()
	_, ok := b.shells[msg.Sid]
	b.mu.Unlock()
	if !ok {
		b.logger.Debug("shell.resize for unknown sid", "sid", msg.Sid)
		return
	}
	b.logger.Debug("shell.resize ignored (wisp has no resize control)",
		"sid", msg.Sid, "cols", msg.Cols, "rows", msg.Rows)
}

// handleStreamCredit replenishes a stream's send window.
func (b *Bridge) handleStreamCredit(msg tunnel.StreamCredit) {
	b.mu.Lock()
	s, ok := b.shells[msg.Sid]
	b.mu.Unlock()
	if !ok {
		b.logger.Debug("stream.credit for unknown sid", "sid", msg.Sid)
		return
	}
	s.addCredit(msg.Bytes)
}

// handleStreamClose tears a stream down at Wisper's request.
func (b *Bridge) handleStreamClose(sid uint32) {
	b.mu.Lock()
	s, ok := b.shells[sid]
	b.mu.Unlock()
	if !ok {
		b.logger.Debug("stream.close for unknown sid", "sid", sid)
		return
	}
	s.closeWithReason("closed")
}

// routeStdin delivers an inbound stdin binary frame to its owning stream.
func (b *Bridge) routeStdin(frame tunnel.BinaryFrame) {
	b.mu.Lock()
	s, ok := b.shells[frame.Sid]
	b.mu.Unlock()
	if !ok {
		b.logger.Debug("stdin binary for unknown sid; dropping", "sid", frame.Sid, "bytes", len(frame.Data))
		return
	}
	s.enqueueStdin(frame.Data)
}

// initialWindow returns the per-stream send window advertised by the hello.ack,
// or the default when none was advertised.
func (b *Bridge) initialWindow() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.initialWindowBytes > 0 {
		return int64(b.initialWindowBytes)
	}
	return defaultInitialWindow
}

// SetInitialWindow records the per-stream send window from the hello.ack. The
// agent calls this once per handshake before any shell.open can arrive.
func (b *Bridge) SetInitialWindow(bytes int) {
	b.mu.Lock()
	b.initialWindowBytes = bytes
	b.mu.Unlock()
}
