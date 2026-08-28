package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// Connection lifecycle tuning.
const (
	// dialTimeout bounds the WebSocket upgrade.
	dialTimeout = 15 * time.Second
	// writeWait bounds a single write (data or control frame).
	writeWait = 10 * time.Second
	// handshakeReadTimeout bounds waiting for the hello.ack after sending hello.
	handshakeReadTimeout = 15 * time.Second
	// fallbackPingInterval is used when the hello.ack does not specify one.
	fallbackPingInterval = 30 * time.Second
)

// heartbeatInterval is the host.heartbeat cadence (docs/TUNNEL.md §7). It is a
// var (not const) so tests can lower it without waiting the production 15s.
var heartbeatInterval = 15 * time.Second

// capabilityProvider returns the current wisp-sourced capability block for
// inclusion in a host.heartbeat (nil to omit it) and the host's status —
// "degraded" when the local wisp broker is unreachable, "" when healthy — so
// the manager can stop routing new leases to a wisp-down host instead of
// watching every lease.create fail. Called once per heartbeat tick.
type capabilityProvider func(ctx context.Context) (*tunnel.Capability, string)

// conn owns a single connected tunnel session: one WebSocket plus its read pump,
// ping ticker, and heartbeat ticker. All data/control writes are serialized
// through writeMu (gorilla forbids concurrent writers); WebSocket ping and close
// go out via WriteControl, which gorilla permits concurrently.
type conn struct {
	ws      *websocket.Conn
	logger  *slog.Logger
	handler FrameHandler
	// capability, when set, is invoked on each heartbeat tick to refresh the
	// manager's view of images/isolation/gpu/capacity mid-session.
	capability capabilityProvider

	writeMu sync.Mutex
}

// writeJSON marshals v and sends it as a single text frame under the write lock.
func (c *conn) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return c.ws.WriteMessage(websocket.TextMessage, b)
}

// writeBinary encodes frame and sends it as a single binary frame under the
// write lock.
func (c *conn) writeBinary(frame tunnel.BinaryFrame) error {
	b, err := frame.Encode()
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return c.ws.WriteMessage(websocket.BinaryMessage, b)
}

// conn implements FrameSender so handlers can reply on the current connection.
func (c *conn) SendControl(v any) error                   { return c.writeJSON(v) }
func (c *conn) SendBinary(frame tunnel.BinaryFrame) error { return c.writeBinary(frame) }

// readHelloAck reads the first frame and requires it to be a valid hello.ack.
func (c *conn) readHelloAck() (tunnel.HelloAck, error) {
	if err := c.ws.SetReadDeadline(time.Now().Add(handshakeReadTimeout)); err != nil {
		return tunnel.HelloAck{}, err
	}
	mt, data, err := c.ws.ReadMessage()
	if err != nil {
		return tunnel.HelloAck{}, fmt.Errorf("read hello.ack: %w", err)
	}
	if mt != websocket.TextMessage {
		return tunnel.HelloAck{}, fmt.Errorf("handshake: expected text hello.ack, got message type %d", mt)
	}
	var env tunnel.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return tunnel.HelloAck{}, fmt.Errorf("handshake: decode envelope: %w", err)
	}
	if env.Type != tunnel.TypeHelloAck {
		return tunnel.HelloAck{}, fmt.Errorf("handshake: expected %q, got %q", tunnel.TypeHelloAck, env.Type)
	}
	var ack tunnel.HelloAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return tunnel.HelloAck{}, fmt.Errorf("handshake: decode hello.ack: %w", err)
	}
	if ack.Proto != tunnel.ProtocolVersion {
		return tunnel.HelloAck{}, fmt.Errorf("handshake: proto mismatch: got %d, want %d", ack.Proto, tunnel.ProtocolVersion)
	}
	return ack, nil
}

// serve runs the read pump, ping ticker, and heartbeat ticker until the peer
// drops, an error occurs, or ctx is canceled. On ctx cancel it returns ctx.Err()
// after issuing a normal close.
func (c *conn) serve(ctx context.Context, pingInterval time.Duration) error {
	if pingInterval <= 0 {
		pingInterval = fallbackPingInterval
	}
	// Dead-peer detection: require a pong (or any read) within ~2x the ping
	// interval; every pong pushes the deadline out.
	readTimeout := 2 * pingInterval
	if err := c.ws.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return err
	}
	c.ws.SetPongHandler(func(string) error {
		return c.ws.SetReadDeadline(time.Now().Add(readTimeout))
	})

	readErr := make(chan error, 1)
	go func() { readErr <- c.readPump() }()

	pingTicker := time.NewTicker(pingInterval)
	defer pingTicker.Stop()
	heartbeatTicker := time.NewTicker(heartbeatInterval)
	defer heartbeatTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			c.writeClose()
			return ctx.Err()
		case err := <-readErr:
			return err
		case <-pingTicker.C:
			if err := c.ping(); err != nil {
				return fmt.Errorf("ping: %w", err)
			}
		case <-heartbeatTicker.C:
			var leases []tunnel.LeaseStatus
			if r, ok := c.handler.(leaseReporter); ok {
				leases = r.Leases()
			}
			// Load.Running is the tracked live-lease count; CPU/Mem stay zero
			// (cheap host metrics can slot in later without changing the wire).
			load := &tunnel.LoadStats{Running: len(leases)}
			var cap *tunnel.Capability
			var status string
			if c.capability != nil {
				cap, status = c.capability(ctx)
			}
			hb := tunnel.NewHostHeartbeat(leases, load, cap)
			hb.Status = status
			if err := c.writeJSON(hb); err != nil {
				return fmt.Errorf("heartbeat: %w", err)
			}
		}
	}
}

// readPump reads frames until the connection errors, routing each one.
func (c *conn) readPump() error {
	for {
		mt, data, err := c.ws.ReadMessage()
		if err != nil {
			return err
		}
		switch mt {
		case websocket.BinaryMessage:
			frame, err := tunnel.DecodeBinaryFrame(data)
			if err != nil {
				c.logger.Warn("drop malformed binary frame", "error", err)
				continue
			}
			c.handler.HandleBinary(c, frame)
		case websocket.TextMessage:
			var env tunnel.Envelope
			if err := json.Unmarshal(data, &env); err != nil {
				c.logger.Warn("drop malformed control frame", "error", err)
				continue
			}
			c.routeControl(env, data)
		default:
			c.logger.Warn("drop unexpected message type", "type", mt)
		}
	}
}

// routeControl dispatches a decoded control frame. Frames this connection owns
// are handled inline; lease/exec/shell/stream frames are delegated to the
// pluggable FrameHandler (the wisp Bridge by default).
func (c *conn) routeControl(env tunnel.Envelope, raw []byte) {
	switch env.Type {
	case tunnel.TypeError:
		var e tunnel.Error
		if err := json.Unmarshal(raw, &e); err != nil {
			c.logger.Warn("drop malformed error frame", "error", err)
			return
		}
		c.logger.Warn("tunnel error frame", "code", e.Code, "message", e.Message, "rid", e.Rid, "sid", e.Sid)
	case tunnel.TypeHello, tunnel.TypeHelloAck, tunnel.TypeHostHeartbeat:
		// Handshake/keepalive frames are not expected inbound post-handshake.
		c.logger.Debug("ignoring unexpected control frame", "t", env.Type)
	default:
		c.handler.HandleControl(c, env, raw)
	}
}

// ping sends a WebSocket ping control frame.
func (c *conn) ping() error {
	return c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait))
}

// writeClose issues a best-effort normal close.
func (c *conn) writeClose() {
	msg := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shutting down")
	_ = c.ws.WriteControl(websocket.CloseMessage, msg, time.Now().Add(writeWait))
}

// dial opens the tunnel WebSocket, authenticating with the host token.
func dial(ctx context.Context, managerURL, hostToken string) (*websocket.Conn, error) {
	dialer := websocket.Dialer{HandshakeTimeout: dialTimeout}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+hostToken)
	ws, resp, err := dialer.DialContext(ctx, managerURL, header)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("dial %s: %w (status %d)", managerURL, err, resp.StatusCode)
		}
		return nil, fmt.Errorf("dial %s: %w", managerURL, err)
	}
	return ws, nil
}
