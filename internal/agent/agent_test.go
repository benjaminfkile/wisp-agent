package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

func testConfig() config.Config {
	return config.Config{
		ManagerURL:   "wss://manager/agent",
		HostToken:    "ht",
		WispURL:      config.DefaultWispURL,
		PingInterval: time.Second,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunStopsOnContextCancel(t *testing.T) {
	a := New(testConfig(), discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := a.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err = %v, want context.Canceled", err)
	}
}

func TestNewRetainsConfig(t *testing.T) {
	cfg := testConfig()
	a := New(cfg, discardLogger())
	if a.cfg.ManagerURL != cfg.ManagerURL {
		t.Fatalf("agent did not retain config: %q", a.cfg.ManagerURL)
	}
}
