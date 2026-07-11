// Command wisp-agent dials the Wisper manager tunnel and bridges it to a local
// wisp broker, so a host can rent its wisp instance on the Wisper marketplace.
//
// See docs/DESIGN.md §5 and docs/TUNNEL.md in the wisper-api repo for the design.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/benjaminfkile/wisp-agent/internal/agent"
	"github.com/benjaminfkile/wisp-agent/internal/config"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		logger.Error("load config", "error", err)
		os.Exit(2)
	}

	// Cancel on SIGINT/SIGTERM so the agent tears the tunnel down cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := agent.New(cfg, logger).Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("agent exited", "error", err)
		os.Exit(1)
	}
}
