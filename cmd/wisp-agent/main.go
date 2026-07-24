// Command wisp-agent dials the Wisper manager tunnel and bridges it to a local
// wisp broker, so a host can rent its wisp instance on the Wisper marketplace.
//
// Alongside the tunnel it serves a loopback control API (internal/control) that a
// local browser UI and scripts drive to configure the agent and connect or
// disconnect the tunnel at runtime. Both run for the process lifetime.
//
// See docs/DESIGN.md §5 and docs/TUNNEL.md in the wisper-api repo for the design.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/agent"
	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/control"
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

	// The store is the single source of truth for the mutable, persisted config
	// (manager URL, tokens, host name). The control server writes through it and
	// the supervisor reads from it on every (re)connect.
	store := control.NewStore(fc, config.Save)
	sup := newReloadableSupervisor(cfg, store, logger)

	// Serve the loopback control API for the process lifetime.
	ctrl := control.New(store, sup, nil, logger)
	go func() {
		if err := ctrl.ListenAndServe(cfg.ControlPort); err != nil {
			logger.Error("control server exited", "error", err)
		}
	}()

	if cfg.HostToken != "" {
		sup.Start()
	} else {
		logger.Info("no host token configured; staying idle until one is supplied")
	}

	<-ctx.Done()
	sup.Stop()
	logger.Info("wisp-agent stopped")
}

// reloadableSupervisor adapts the runtime config store to the control server's
// Supervisor interface. Each time it starts a disconnected tunnel it rebuilds the
// underlying agent from the current persisted config, so a manager URL, host
// token, or wisp setting changed through the control API takes effect on the next
// connect without restarting the process.
type reloadableSupervisor struct {
	base   config.Config
	store  *control.Store
	logger *slog.Logger

	mu      sync.Mutex
	sup     *agent.Supervisor
	running bool
}

func newReloadableSupervisor(base config.Config, store *control.Store, logger *slog.Logger) *reloadableSupervisor {
	return &reloadableSupervisor{base: base, store: store, logger: logger}
}

// build assembles a fresh Supervisor from the base (flag/env) config overlaid
// with the current persisted config values.
func (r *reloadableSupervisor) build() *agent.Supervisor {
	cfg := r.base
	fc := r.store.Snapshot()
	if fc.ManagerURL != "" {
		cfg.ManagerURL = fc.ManagerURL
	}
	if fc.HostToken != "" {
		cfg.HostToken = fc.HostToken
	}
	if fc.WispURL != "" {
		cfg.WispURL = fc.WispURL
	}
	if fc.WispToken != "" {
		cfg.WispToken = fc.WispToken
	}
	if fc.HostName != "" {
		cfg.HostName = fc.HostName
	}
	return agent.NewSupervisor(agent.New(cfg, r.logger), r.logger)
}

func (r *reloadableSupervisor) Start() {
	r.mu.Lock()
	if !r.running {
		// Rebuild from current config on each fresh connect.
		r.sup = r.build()
		r.running = true
	}
	sup := r.sup
	r.mu.Unlock()
	sup.Start()
}

func (r *reloadableSupervisor) Stop() {
	r.mu.Lock()
	sup := r.sup
	r.running = false
	r.mu.Unlock()
	if sup != nil {
		sup.Stop()
	}
}

func (r *reloadableSupervisor) State() agent.State {
	r.mu.Lock()
	sup := r.sup
	r.mu.Unlock()
	if sup == nil {
		return agent.State{Status: agent.StatusDisconnected, Since: time.Now()}
	}
	return sup.State()
}
