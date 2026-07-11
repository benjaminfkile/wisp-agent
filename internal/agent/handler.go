package agent

import (
	"log/slog"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// FrameHandler receives inbound tunnel frames that the connection lifecycle does
// not handle itself: lease/exec/shell/stream control frames and binary stream
// frames. Phase 1 ships a no-op logging handler; the wisp-bridge task supplies
// the real implementation that maps these onto local wisp API calls.
type FrameHandler interface {
	// HandleControl is invoked for a JSON control frame whose type the connection
	// does not own. raw is the original frame bytes; env is its decoded header.
	HandleControl(env tunnel.Envelope, raw []byte)
	// HandleBinary is invoked for a decoded binary stream frame.
	HandleBinary(frame tunnel.BinaryFrame)
}

// logHandler is the Phase-1 default FrameHandler: it logs and discards.
type logHandler struct {
	logger *slog.Logger
}

func (h logHandler) HandleControl(env tunnel.Envelope, raw []byte) {
	h.logger.Debug("unhandled control frame (no bridge yet)",
		"t", env.Type, "rid", env.Rid, "sid", env.Sid, "bytes", len(raw))
}

func (h logHandler) HandleBinary(frame tunnel.BinaryFrame) {
	h.logger.Debug("unhandled binary frame (no bridge yet)",
		"channel", frame.Channel, "sid", frame.Sid, "bytes", len(frame.Data))
}
