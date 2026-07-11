// Package agent runs the wisp-agent: it dials the Wisper tunnel and bridges tunnel
// frames to the local wisp broker's HTTP/WS API (docs/DESIGN.md §5, docs/TUNNEL.md).
//
// The agent is a thin, marketplace-blind bridge — it speaks only wisp's public
// API locally and the tunnel protocol upward. This file owns the connection
// lifecycle: dial + hello/hello.ack handshake, keepalive, and the reconnect loop.
// Frame-to-wisp bridging is delegated to a pluggable FrameHandler.
package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"math/rand"
	"net/http"
	"strings"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
	"github.com/benjaminfkile/wisp-agent/internal/version"
	"github.com/benjaminfkile/wisp-agent/internal/wisp"
)

// Reconnect backoff bounds (docs/TUNNEL.md §7): exponential from initialBackoff
// to maxBackoff, with jitter.
const (
	initialBackoff = 250 * time.Millisecond
	maxBackoff     = 15 * time.Second
)

// Advertised capacity defaults, used until config/host introspection supplies
// real ceilings.
const (
	defaultMaxLeases  = 10
	defaultMaxStreams = 64
)

// wispImagesTimeout bounds the local wisp GET /images capability probe.
const wispImagesTimeout = 5 * time.Second

// Agent bridges one Wisper tunnel to a local wisp instance.
type Agent struct {
	cfg     config.Config
	logger  *slog.Logger
	handler FrameHandler
	http    *http.Client

	// onSession, if set, is invoked with each accepted hello.ack. Used by tests
	// to observe successful handshakes without exporting connection state.
	onSession func(tunnel.HelloAck)
}

// backgroundPoller is the optional interface a FrameHandler implements to run
// background work (e.g. TTL-expiry polling) for the lifetime of the run context.
type backgroundPoller interface {
	Poll(ctx context.Context)
}

// senderSetter is the optional interface a FrameHandler implements to receive the
// active FrameSender when a session comes up (and nil when it ends).
type senderSetter interface {
	SetSender(FrameSender)
}

// windowSetter is the optional interface a FrameHandler implements to learn the
// per-stream send window negotiated in the hello.ack (docs/TUNNEL.md §9).
type windowSetter interface {
	SetInitialWindow(bytes int)
}

// Option customizes an Agent at construction.
type Option func(*Agent)

// WithFrameHandler installs a custom inbound FrameHandler in place of the
// Phase-1 no-op logging handler.
func WithFrameHandler(h FrameHandler) Option {
	return func(a *Agent) { a.handler = h }
}

// New constructs an Agent from validated configuration.
func New(cfg config.Config, logger *slog.Logger, opts ...Option) *Agent {
	a := &Agent{
		cfg:    cfg,
		logger: logger,
		http:   &http.Client{Timeout: wispImagesTimeout},
	}
	for _, opt := range opts {
		opt(a)
	}
	if a.handler == nil {
		// Default: bridge inbound tunnel frames to the local wisp broker. wisp
		// calls govern their own timeouts via per-call contexts, so the client
		// itself is left untimed.
		wispClient := wisp.NewClient(cfg.WispURL, cfg.WispToken, &http.Client{})
		a.handler = NewBridge(cfg, wispClient, logger)
	}
	return a
}

// Run connects to the manager and maintains the tunnel until ctx is canceled,
// returning ctx.Err() on a clean shutdown. On any disconnect it reconnects with
// exponential backoff + jitter, redoing the dial and handshake each time.
func (a *Agent) Run(ctx context.Context) error {
	a.logger.Info("wisp-agent starting",
		"manager", a.cfg.ManagerURL,
		"wisp", a.cfg.WispURL,
		"ping_interval", a.cfg.PingInterval.String(),
	)
	defer a.logger.Info("wisp-agent stopping")

	// Start any background work the handler needs (e.g. the bridge's TTL-expiry
	// poller), tied to the run context.
	if p, ok := a.handler.(backgroundPoller); ok {
		go p.Poll(ctx)
	}

	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		handshaked, err := a.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if handshaked {
			// A healthy session resets the backoff schedule.
			backoff = initialBackoff
		}

		delay := jitter(backoff)
		a.logger.Warn("tunnel connection ended; reconnecting",
			"error", err, "delay", delay.String())

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		backoff = nextBackoff(backoff)
	}
}

// runOnce performs one full connection attempt: dial, handshake, then serve the
// session until it ends. handshaked reports whether the hello.ack was accepted
// (so the caller can reset backoff on a session that actually came up).
func (a *Agent) runOnce(ctx context.Context) (handshaked bool, err error) {
	ws, err := dial(ctx, a.cfg.ManagerURL, a.cfg.HostToken)
	if err != nil {
		return false, err
	}
	defer ws.Close()

	c := &conn{ws: ws, logger: a.logger, handler: a.handler}

	hello := tunnel.NewHello(version.Version, "unknown", a.buildCapability(ctx), a.capacity())
	if err := c.writeJSON(hello); err != nil {
		return false, err
	}

	ack, err := c.readHelloAck()
	if err != nil {
		return false, err
	}
	a.logger.Info("tunnel handshake complete",
		"session", ack.SessionID,
		"ping_interval_ms", ack.PingIntervalMs,
		"grace_seconds", ack.GraceSeconds,
	)
	if a.onSession != nil {
		a.onSession(ack)
	}

	// Give the handler the active connection so it can push unsolicited frames
	// (e.g. the bridge's lease.ended), and clear it when the session ends.
	if s, ok := a.handler.(senderSetter); ok {
		s.SetSender(c)
		defer s.SetSender(nil)
	}
	// Adopt the negotiated per-stream send window for shell/stream flow control.
	if w, ok := a.handler.(windowSetter); ok {
		w.SetInitialWindow(ack.InitialWindowBytes)
	}

	pingInterval := a.cfg.PingInterval
	if ack.PingIntervalMs > 0 {
		pingInterval = time.Duration(ack.PingIntervalMs) * time.Millisecond
	}
	return true, c.serve(ctx, pingInterval)
}

// capacity reports the host's advertised lease/stream ceilings.
func (a *Agent) capacity() tunnel.Capacity {
	return tunnel.Capacity{MaxLeases: defaultMaxLeases, MaxStreams: defaultMaxStreams}
}

// buildCapability derives the hello capability from the local wisp broker's
// GET /images (unauthenticated). If wisp is unreachable it logs a warning and
// returns a minimal, non-null capability so the handshake still proceeds.
func (a *Agent) buildCapability(ctx context.Context) tunnel.Capability {
	minimal := tunnel.Capability{
		Images: []string{},
		Limits: tunnel.CapabilityLimits{Networks: []string{}},
	}

	url := strings.TrimRight(a.cfg.WispURL, "/") + "/images"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		a.logger.Warn("wisp /images: build request failed; using minimal capability", "error", err)
		return minimal
	}
	resp, err := a.http.Do(req)
	if err != nil {
		a.logger.Warn("wisp /images unreachable; using minimal capability", "error", err)
		return minimal
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		a.logger.Warn("wisp /images non-200; using minimal capability", "status", resp.StatusCode)
		return minimal
	}

	// The /images response mirrors the capability shape (images/default/limits).
	var cap tunnel.Capability
	if err := json.NewDecoder(resp.Body).Decode(&cap); err != nil {
		a.logger.Warn("wisp /images decode failed; using minimal capability", "error", err)
		return minimal
	}
	if cap.Images == nil {
		cap.Images = []string{}
	}
	if cap.Limits.Networks == nil {
		cap.Limits.Networks = []string{}
	}
	return cap
}

// jitter returns d reduced to a random point in [d/2, d] to spread reconnects.
func jitter(d time.Duration) time.Duration {
	half := d / 2
	return half + time.Duration(rand.Int63n(int64(half)+1))
}

// nextBackoff doubles d, capped at maxBackoff.
func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}
