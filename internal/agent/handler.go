package agent

import (
	"log/slog"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// FrameSender lets a FrameHandler reply on the connection the inbound frame
// arrived on. It is implemented by *conn; both methods are safe for concurrent
// use (writes are serialized), so a handler may capture the sender and reply
// from a goroutine after a slow wisp call.
type FrameSender interface {
	// SendControl marshals v to a JSON control frame and sends it.
	SendControl(v any) error
	// SendBinary sends a binary stream frame.
	SendBinary(frame tunnel.BinaryFrame) error
}

// FrameHandler receives inbound tunnel frames that the connection lifecycle does
// not handle itself: lease/exec/shell/stream control frames and binary stream
// frames. It is handed a FrameSender so it can reply on the current connection.
type FrameHandler interface {
	// HandleControl is invoked for a JSON control frame whose type the connection
	// does not own. raw is the original frame bytes; env is its decoded header.
	HandleControl(sender FrameSender, env tunnel.Envelope, raw []byte)
	// HandleBinary is invoked for a decoded binary stream frame.
	HandleBinary(sender FrameSender, frame tunnel.BinaryFrame)
}

// logHandler is a no-op FrameHandler that logs and discards. It is retained for
// tests and as a fallback; the agent's default handler is the wisp bridge.
type logHandler struct {
	logger *slog.Logger
}

func (h logHandler) HandleControl(_ FrameSender, env tunnel.Envelope, raw []byte) {
	h.logger.Debug("unhandled control frame",
		"t", env.Type, "rid", env.Rid, "sid", env.Sid, "bytes", len(raw))
}

func (h logHandler) HandleBinary(_ FrameSender, frame tunnel.BinaryFrame) {
	h.logger.Debug("unhandled binary frame",
		"channel", frame.Channel, "sid", frame.Sid, "bytes", len(frame.Data))
}
