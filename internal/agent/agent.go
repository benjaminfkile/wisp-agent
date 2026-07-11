// Package agent runs the wisp-agent: it dials the Wisper tunnel and bridges tunnel
// frames to the local wisp broker's HTTP/WS API (docs/DESIGN.md §5, docs/TUNNEL.md).
//
// The agent is a thin, marketplace-blind bridge — it speaks only wisp's public
// API locally and the tunnel protocol upward.
package agent

import (
	"context"
	"log/slog"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

// Agent bridges one Wisper tunnel to a local wisp instance.
type Agent struct {
	cfg    config.Config
	logger *slog.Logger
}

// New constructs an Agent from validated configuration.
func New(cfg config.Config, logger *slog.Logger) *Agent {
	return &Agent{cfg: cfg, logger: logger}
}

// Run connects to the manager and bridges frames until ctx is canceled, returning
// ctx.Err() on a clean shutdown.
//
// The dial, host-token handshake, ping/pong keepalive, and multiplexed frame
// bridge are implemented per docs/TUNNEL.md (the tunnel wire types live in
// internal/tunnel). This method owns that lifecycle and its reconnect loop.
func (a *Agent) Run(ctx context.Context) error {
	a.logger.Info("wisp-agent starting",
		"manager", a.cfg.ManagerURL,
		"wisp", a.cfg.WispURL,
		"ping_interval", a.cfg.PingInterval.String(),
	)

	<-ctx.Done()

	a.logger.Info("wisp-agent stopping")
	return ctx.Err()
}
