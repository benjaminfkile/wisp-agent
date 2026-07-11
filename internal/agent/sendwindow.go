package agent

import (
	"sync"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// flowWindow is the per-stream send-window credit flow control shared by the
// interactive-shell and streaming-exec bridges (docs/TUNNEL.md §9). The agent is
// the sender: it may transmit up to `window` bytes on the stream before it must
// block for a stream.credit from Wisper. Each frame decrements the window; at 0
// the sender BLOCKS (via acquire) until credit replenishes it. The window must
// never exceed maxWindow — a peer grant that pushes it over means Wisper granted
// credit for bytes it never received, a flow violation.
//
// Both shellStream and execStream embed *flowWindow so the credit logic lives in
// exactly one place; the streams add only their transport-specific teardown.
type flowWindow struct {
	mu        sync.Mutex
	cond      *sync.Cond
	window    int64
	maxWindow int64
	closed    bool
	// done is closed when the window is torn down.
	done chan struct{}
}

// newFlowWindow builds a flow window with the given initial (and maximum) send
// window. A non-positive initial falls back to the default.
func newFlowWindow(initial int64) *flowWindow {
	if initial <= 0 {
		initial = defaultInitialWindow
	}
	w := &flowWindow{
		window:    initial,
		maxWindow: initial,
		done:      make(chan struct{}),
	}
	w.cond = sync.NewCond(&w.mu)
	return w
}

// acquire blocks until send credit is available, then reserves up to want bytes
// (capped by the remaining window and MaxPayload) and returns the amount
// reserved. It returns 0 if the window is closed while waiting.
func (w *flowWindow) acquire(want int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.window <= 0 && !w.closed {
		w.cond.Wait()
	}
	if w.closed {
		return 0
	}
	n := int64(want)
	if n > w.window {
		n = w.window
	}
	if n > tunnel.MaxPayload {
		n = tunnel.MaxPayload
	}
	w.window -= n
	return int(n)
}

// credit replenishes the send window from a stream.credit and wakes any waiter.
// It returns true if the grant pushed the window past its maximum — a flow
// violation the caller must act on (tearing the stream down).
func (w *flowWindow) credit(bytes int) (overGrant bool) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return false
	}
	w.window += int64(bytes)
	over := w.window > w.maxWindow
	w.mu.Unlock()

	if over {
		return true
	}
	w.cond.Broadcast()
	return false
}

// markClosed marks the window closed exactly once, closes done, and wakes any
// waiter blocked in acquire. It returns false if the window was already closed.
func (w *flowWindow) markClosed() bool {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return false
	}
	w.closed = true
	close(w.done)
	w.mu.Unlock()
	w.cond.Broadcast()
	return true
}

// isClosed reports whether the window has been torn down.
func (w *flowWindow) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

// doneCh returns a channel closed when the window is torn down.
func (w *flowWindow) doneCh() <-chan struct{} { return w.done }
