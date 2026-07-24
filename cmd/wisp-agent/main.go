// Command wisp-agent dials the Wisper manager tunnel and bridges it to a local
// wisp broker, so a host can rent its wisp instance on the Wisper marketplace.
//
// See docs/DESIGN.md §5 and docs/TUNNEL.md in the wisper-api repo for the design.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/benjaminfkile/wisp-agent/internal/agent"
	"github.com/benjaminfkile/wisp-agent/internal/config"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// Persisted file values are the base; flags/env layer on top. A missing or
	// unreadable file is non-fatal — the agent falls back to flags/env/defaults.
	fc, err := config.LoadFile()
	if err != nil {
		logger.Warn("read config file failed; continuing with flags/env only", "error", err)
	}

	cfg, err := config.LoadRuntime(os.Args[1:], fc)
	if err != nil {
		logger.Error("load config", "error", err)
		os.Exit(2)
	}

	// Cancel on SIGINT/SIGTERM so the process (and any live tunnel) shuts down
	// cleanly. The supervisor keeps the process alive regardless of tunnel state.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sup := agent.NewSupervisor(agent.New(cfg, logger), logger)

	if cfg.HostToken != "" {
		sup.Start()
	} else {
		logger.Info("no host token configured; staying idle until one is supplied")
	}

	<-ctx.Done()
	sup.Stop()
	logger.Info("wisp-agent stopped")
}
