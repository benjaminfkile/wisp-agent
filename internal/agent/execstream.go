package agent

import (
	"context"
	"log/slog"
	"sync"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// execStream is the agent side of one streaming-exec stream: a wisp streaming
// command whose live output is piped back to Wisper as binary frames (channel 1 =
// stdout, channel 2 = stderr) tagged with the stream sid, governed by the same
// per-stream credit flow control as the interactive shell (§9).
//
// Output is UNIDIRECTIONAL (agent → Wisper): there is no stdin, so only the send
// window applies. The embedded *flowWindow is that send window; the exec stream
// adds only the ctx cancel that stops the wisp request and its one-shot teardown.
type execStream struct {
	sid    uint32
	sender FrameSender
	logger *slog.Logger
	onDone func() // removes the stream from the bridge map (called once)

	*flowWindow

	cancel    context.CancelFunc
	closeOnce sync.Once
}

func newExecStream(sid uint32, sender FrameSender, initialWindow int64, logger *slog.Logger, cancel context.CancelFunc, onDone func()) *execStream {
	return &execStream{
		sid:        sid,
		sender:     sender,
		logger:     logger,
		onDone:     onDone,
		flowWindow: newFlowWindow(initialWindow),
		cancel:     cancel,
	}
}

// sendOutput forwards a live output chunk to Wisper on the given channel in
// window- and MaxPayload-bounded pieces, blocking on the send window rather than
// dropping bytes. It returns errStreamClosed if the stream is torn down while
// waiting for credit, or the send error on a transport failure.
func (s *execStream) sendOutput(channel byte, data []byte) error {
	for len(data) > 0 {
		n := s.acquire(len(data))
		if n == 0 {
			return errStreamClosed
		}
		frame := tunnel.BinaryFrame{Channel: channel, Sid: s.sid, Data: data[:n]}
		if err := s.sender.SendBinary(frame); err != nil {
			s.logger.Warn("exec output send failed", "sid", s.sid, "channel", channel, "error", err)
			return err
		}
		data = data[n:]
	}
	return nil
}

// addCredit replenishes the send window from a stream.credit. An over-grant past
// the window maximum is a flow violation that tears the stream down.
func (s *execStream) addCredit(bytes int) {
	if s.credit(bytes) {
		s.logger.Warn("exec stream credit over-grant", "sid", s.sid)
		s.fail("flow_violation")
	}
}

// shutdown performs the one-shot teardown common to every ending: it marks the
// send window closed (waking any blocked sender), cancels the wisp request, and
// drops the stream from the bridge map. It returns true only for the first caller,
// so exactly one terminal frame is emitted even if the SSE goroutine and a peer
// stream.close race.
func (s *execStream) shutdown() bool {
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

// sendExit tears the stream down and reports the command's exit code on a clean
// SSE exit.
func (s *execStream) sendExit(exitCode int) {
	if s.shutdown() {
		s.send(tunnel.NewExecExit(s.sid, exitCode))
	}
}

// fail tears the stream down and reports stream.closed{reason} on an SSE error, a
// wisp transport failure, or a flow violation.
func (s *execStream) fail(reason string) {
	if s.shutdown() {
		s.send(tunnel.NewStreamClosed(s.sid, reason))
	}
}

// closeByPeer tears the stream down at Wisper's request (stream.close): it just
// cancels the wisp exec and drops the stream — no terminal frame, since Wisper
// asked for the close.
func (s *execStream) closeByPeer() {
	s.shutdown()
}

func (s *execStream) send(v any) {
	if err := s.sender.SendControl(v); err != nil {
		s.logger.Warn("exec stream control send failed", "sid", s.sid, "error", err)
	}
}

// ---- Bridge streaming-exec handlers ---------------------------------------

// handleExecOpen starts a streaming command on the lease's wisp contract and pipes
// its live output back to Wisper. An unknown lease yields an error frame
// {rid, code:"unknown_lease"}; otherwise it confirms with exec.opened{rid, sid}
// and runs the wisp SSE stream in a goroutine.
func (b *Bridge) handleExecOpen(sender FrameSender, msg tunnel.ExecOpen) {
	b.mu.Lock()
	ls, ok := b.leases[msg.LeaseID]
	b.mu.Unlock()
	if !ok {
		b.logger.Warn("exec.open for unknown lease", "leaseId", msg.LeaseID, "sid", msg.Sid)
		b.sendError(sender, msg.Rid, "unknown_lease", "no such lease: "+msg.LeaseID)
		return
	}
	contractID := ls.contractID
	contractToken := ls.contractToken

	sid := msg.Sid
	ctx, cancel := context.WithCancel(context.Background())

	var stream *execStream
	stream = newExecStream(sid, sender, b.initialWindow(), b.logger, cancel, func() {
		b.mu.Lock()
		if b.execs[sid] == stream {
			delete(b.execs, sid)
		}
		b.mu.Unlock()
	})

	b.mu.Lock()
	if b.execs == nil {
		b.execs = make(map[uint32]*execStream)
	}
	b.execs[sid] = stream
	b.mu.Unlock()

	b.send(sender, tunnel.NewExecOpened(msg.Rid, sid))

	go func() {
		exitCode, err := b.wisp.ExecStream(ctx, contractID, contractToken, msg.Command, func(ch wisp.ExecChunk) error {
			return stream.sendOutput(chunkChannel(ch.Stream), ch.Data)
		})
		if err != nil {
			// ctx cancellation (peer close) races here: shutdown is idempotent, so a
			// peer-requested close already tore the stream down and this is a no-op.
			b.logger.Debug("exec stream ended with error", "sid", sid, "error", err)
			stream.fail("exec_error")
			return
		}
		stream.sendExit(exitCode)
	}()
}

// chunkChannel maps a wisp SSE stream name to the tunnel binary channel: stderr →
// 2, everything else (stdout) → 1.
func chunkChannel(stream string) byte {
	if stream == "stderr" {
		return tunnel.ChannelStderr
	}
	return tunnel.ChannelStdout
}
