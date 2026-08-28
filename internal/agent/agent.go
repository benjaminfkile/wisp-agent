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
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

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

// Resync retry policy: the local wisp broker is usually reachable within
// milliseconds, so a brief exponential sequence covers transient blips before
// bubbling the failure up to the reconnect loop, which will redial and try
// again. Delaying hello (and thus the first heartbeat) is deliberate — see
// Bridge.Resync for why an empty live-lease set must never be reported before
// resync has succeeded.
const (
	resyncInitialBackoff = 100 * time.Millisecond
	resyncMaxBackoff     = 2 * time.Second
	resyncMaxAttempts    = 5
)

// Hello capability probe retry policy: identical shape to the resync retry
// policy above. The agent must never send a hello it cannot back with a real
// GET /images probe. An empty isolation_levels at hello is normalized to
// ["shared"] by wisper-api and persisted, silently downgrading an
// operator-gated host on any wisp blip. A brief bounded retry covers transient
// failures; on exhaustion the caller drops the WebSocket and the reconnect
// loop redials from scratch, exactly like a failed resync.
const (
	capabilityInitialBackoff = 100 * time.Millisecond
	capabilityMaxBackoff     = 2 * time.Second
	capabilityMaxAttempts    = 5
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

// resyncer is the optional interface a FrameHandler implements to rebuild its
// lease map from the local wisp broker before hello is sent. The agent invokes
// it at every session start so the first host.heartbeat carries the true live
// lease set rather than the empty in-memory map of a freshly-restarted process.
type resyncer interface {
	Resync(ctx context.Context) error
}

// Option customizes an Agent at construction.
type Option func(*Agent)

// WithFrameHandler installs a custom inbound FrameHandler in place of the
// default wisp Bridge.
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
	// The wisp client (untimed: wisp calls govern their own timeouts via per-call
	// contexts) bridges frames to the local wisp broker.
	wispClient := wisp.NewClient(cfg.WispURL, cfg.WispToken, &http.Client{})
	for _, opt := range opts {
		opt(a)
	}
	if a.handler == nil {
		// Default: bridge inbound tunnel frames to the local wisp broker.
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

		base, stop, superseded := planReconnect(err, a.cfg.SupersedeBackoff, backoff)
		if superseded && stop {
			// Another agent holds the tunnel for this host token and the
			// operator opted out of reconnecting; give up rather than fight it.
			a.logger.Warn("tunnel superseded by another agent holding this host token; not reconnecting",
				"error", err)
			return err
		}

		delay := jitter(base)
		if superseded {
			a.logger.Warn("tunnel superseded by another agent holding this host token; backing off",
				"error", err, "delay", delay.String())
		} else {
			a.logger.Warn("tunnel connection ended; reconnecting",
				"error", err, "delay", delay.String())
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}

		if superseded {
			// The supersede cool-down is a full reset, not a step in the fast
			// network-drop schedule: a later genuine drop should reconnect fast.
			backoff = initialBackoff
		} else {
			backoff = nextBackoff(backoff)
		}
	}
}

// planReconnect decides how the reconnect loop should react to a session that
// ended with err. A server-initiated supersede close means another agent grabbed
// this host token's tunnel; hot-reconnecting would fight it in a reconnect storm,
// so back off by supersedeBackoff (or stop when it is non-positive). Ordinary
// drops (network errors, dead-peer timeouts) keep the fast exponential schedule.
//
// base is the delay to wait before the next dial (jitter is applied by the
// caller); stop reports whether to abandon the reconnect loop entirely;
// superseded reports whether the close was a supersede.
func planReconnect(err error, supersedeBackoff, normalBackoff time.Duration) (base time.Duration, stop, superseded bool) {
	if !isSupersedeClose(err) {
		return normalBackoff, false, false
	}
	if supersedeBackoff <= 0 {
		return 0, true, true
	}
	return supersedeBackoff, false, true
}

// isSupersedeClose reports whether err is a manager-initiated WebSocket close
// signalling that another connection superseded this one. The manager sends a
// normal (1000) close whose reason names the supersede; be lenient about the
// exact code and match on the reason text so a policy-violation (1008) variant
// is caught too.
func isSupersedeClose(err error) bool {
	var ce *websocket.CloseError
	if !errors.As(err, &ce) {
		return false
	}
	text := strings.ToLower(ce.Text)
	return strings.Contains(text, "supersed") || strings.Contains(text, "superced")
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

	c := &conn{
		ws:         ws,
		logger:     a.logger,
		handler:    a.handler,
		capability: a.buildHeartbeatCapability,
	}

	// Rebuild the handler's lease map from wisp BEFORE sending hello, so the
	// first host.heartbeat carries the true live set. If resync ultimately fails
	// we abandon this connection (no hello, no heartbeat) rather than come up
	// advertising an empty lease list; the reconnect loop will retry the whole
	// cycle with its own backoff.
	if r, ok := a.handler.(resyncer); ok {
		if err := a.resyncLeases(ctx, r); err != nil {
			return false, err
		}
	}

	// Probe wisp's capability from GET /images BEFORE sending hello, on the
	// same principle as resync: an unknown-capability hello (empty
	// isolation_levels / blank default_isolation) is normalized by wisper-api
	// to ["shared"]/"shared" and persisted, silently downgrading an
	// operator-gated host on any wisp blip. If the probe ultimately fails we
	// abandon this connection rather than send a hello we cannot back; the
	// reconnect loop redials with its own backoff (task #190).
	cap, err := a.buildHelloCapability(ctx)
	if err != nil {
		return false, err
	}
	hello := tunnel.NewHello(version.Version, "unknown", cap, a.capacity(cap))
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

// resyncLeases invokes the handler's resync with a bounded exponential backoff.
// A wisp broker on the same host is almost always reachable in the first try;
// this retry loop covers transient blips (e.g. broker mid-restart) without
// leaving the manager waiting for the hello indefinitely. On exhaustion the
// caller drops the WebSocket, letting the reconnect loop redial from scratch.
func (a *Agent) resyncLeases(ctx context.Context, r resyncer) error {
	backoff := resyncInitialBackoff
	var lastErr error
	for attempt := 1; attempt <= resyncMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := r.Resync(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		a.logger.Warn("wisp lease resync failed; retrying",
			"attempt", attempt, "max", resyncMaxAttempts, "error", err)
		if attempt == resyncMaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > resyncMaxBackoff {
			backoff = resyncMaxBackoff
		}
	}
	return fmt.Errorf("wisp lease resync failed after %d attempts: %w", resyncMaxAttempts, lastErr)
}

// capacity reports the host's advertised lease/stream ceilings. When the host's
// wisp advertises a positive max_contracts in its capacity block, that becomes
// the maxLeases ceiling; otherwise the conservative hardcoded default stands.
// maxStreams is always the hardcoded default (wisp does not advertise it).
func (a *Agent) capacity(cap tunnel.Capability) tunnel.Capacity {
	maxLeases := defaultMaxLeases
	if cap.Capacity != nil && cap.Capacity.MaxContracts > 0 {
		maxLeases = cap.Capacity.MaxContracts
	}
	return tunnel.Capacity{MaxLeases: maxLeases, MaxStreams: defaultMaxStreams}
}

// buildHelloCapability derives the hello capability from the local wisp broker
// with the SAME single GET /images fetch the heartbeat uses (task #178) but
// with a bounded retry sequence around it (task #190). The agent must never
// send a hello it cannot back with a real probe: an unknown-capability hello
// (empty isolation_levels / blank default_isolation) is normalized by
// wisper-api at hello time to ["shared"]/"shared" and persisted, which
// silently downgrades an operator-gated host (kata/gvisor) to the
// always-available tier on any wisp blip. On exhaustion the caller drops the
// WebSocket and the reconnect loop redials from scratch, exactly like a
// failed resync.
func (a *Agent) buildHelloCapability(ctx context.Context) (tunnel.Capability, error) {
	backoff := capabilityInitialBackoff
	var lastErr error
	for attempt := 1; attempt <= capabilityMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return tunnel.Capability{}, err
		}
		cap, err := a.tryBuildCapability(ctx)
		if err == nil {
			return cap, nil
		}
		lastErr = err
		a.logger.Warn("wisp /images probe for hello failed; retrying",
			"attempt", attempt, "max", capabilityMaxAttempts, "error", err)
		if attempt == capabilityMaxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return tunnel.Capability{}, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > capabilityMaxBackoff {
			backoff = capabilityMaxBackoff
		}
	}
	return tunnel.Capability{}, fmt.Errorf("wisp /images probe failed after %d attempts: %w", capabilityMaxAttempts, lastErr)
}

// buildHeartbeatCapability derives the capability block carried in each
// host.heartbeat and the host status with a SINGLE GET /images per tick:
// images/limits/capacity AND the isolation block are read from one response
// so a transient failure on a second call can never downgrade an
// operator-gated host's advertised isolation tier (kata/gvisor) to the
// fallback ["shared"]/"shared" while the rest of the capability block still
// ships upstream.
//
// Contract: if ANY part of the fetch/decode fails, the ENTIRE capability
// field is omitted (nil, "degraded") — no partially-degraded block ever goes
// upstream. Per docs/TUNNEL.md host.heartbeat, an absent capability means "no
// update; keep last known"; the "degraded" status is the explicit signal for
// the manager to stop routing new leases here (task #53).
//
// Per-tick reads double as a wisp health check: when wisp returns, the next
// tick reports healthy again — no reconnect required. The single 5s-timeout
// call keeps total added latency per tick well under the ping interval. The
// heartbeat path is deliberately all-or-nothing (single attempt, no retry):
// the manager keeps its last-known capability on a missed tick, so a brief
// blip does not need a retry loop the way hello does (task #190).
func (a *Agent) buildHeartbeatCapability(ctx context.Context) (*tunnel.Capability, string) {
	cap, err := a.tryBuildCapability(ctx)
	if err != nil {
		a.logger.Warn("local wisp unreachable at heartbeat; reporting host as degraded upstream", "error", err)
		return nil, "degraded"
	}
	return &cap, ""
}

// tryBuildCapability performs the single GET /images fetch shared by hello
// (task #178) and every heartbeat tick (task #64), decoding both the
// top-level capability fields (images/limits/capacity/gpu) and the nested
// isolation block from the same response body. On any failure
// (build/transport/non-200/decode) it returns a non-nil error so the caller
// can decide whether to retry (hello) or omit the capability entirely
// (heartbeat). When wisp responds but reports no isolation levels the safe
// ["shared"]/"shared" is substituted; that is not a transient failure but a
// real (if odd) wisp reply, and shared is the always-available level.
func (a *Agent) tryBuildCapability(ctx context.Context) (tunnel.Capability, error) {
	url := strings.TrimRight(a.cfg.WispURL, "/") + "/images"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return tunnel.Capability{}, fmt.Errorf("wisp /images: build request: %w", err)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return tunnel.Capability{}, fmt.Errorf("wisp /images unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return tunnel.Capability{}, fmt.Errorf("wisp /images non-200: status %d", resp.StatusCode)
	}
	// Decode BOTH the tunnel.Capability fields and wisp's nested "isolation"
	// block from the same response body. Wisp advertises isolation at
	// /images.isolation.{supported,default}; the top-level isolation_levels
	// fields on tunnel.Capability are populated from that nested block below.
	var doc struct {
		tunnel.Capability
		Isolation struct {
			Supported []string `json:"supported"`
			Default   string   `json:"default"`
		} `json:"isolation"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return tunnel.Capability{}, fmt.Errorf("wisp /images decode: %w", err)
	}
	cap := doc.Capability
	if cap.Images == nil {
		cap.Images = []string{}
	}
	if cap.Limits.Networks == nil {
		cap.Limits.Networks = []string{}
	}
	cap.IsolationLevels = doc.Isolation.Supported
	cap.DefaultIsolation = doc.Isolation.Default
	if len(cap.IsolationLevels) == 0 {
		cap.IsolationLevels = []string{"shared"}
	}
	if cap.DefaultIsolation == "" {
		cap.DefaultIsolation = "shared"
	}
	return cap, nil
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
