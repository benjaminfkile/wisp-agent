// Package config loads wisp-agent configuration from command-line flags and the
// environment. Flags take precedence over environment variables.
package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"
)

// Defaults.
const (
	// DefaultWispURL is the local wisp broker the agent bridges to.
	DefaultWispURL = "http://127.0.0.1:8080"
	// DefaultPingInterval is the tunnel keepalive cadence (docs/TUNNEL.md §7).
	DefaultPingInterval = 30 * time.Second
)

// Config is the validated runtime configuration for the agent.
type Config struct {
	// ManagerURL is the Wisper tunnel endpoint, e.g.
	// wss://<wisper-host>/agent.
	ManagerURL string
	// HostToken authenticates the tunnel handshake (docs/TUNNEL.md §3).
	HostToken string
	// WispURL is the local wisp broker base URL.
	WispURL string
	// WispToken is the local wisp app token used for broker calls.
	WispToken string
	// PingInterval is the WebSocket ping cadence.
	PingInterval time.Duration
}

// Load parses configuration from args (typically os.Args[1:]). Each flag falls
// back to a WISP_AGENT_* environment variable; a flag given on the command line
// overrides the environment. It returns an error if required values are missing.
func Load(args []string) (Config, error) {
	fs := flag.NewFlagSet("wisp-agent", flag.ContinueOnError)
	managerURL := fs.String("manager", env("WISP_AGENT_MANAGER", ""), "Wisper manager tunnel URL (wss://...)")
	hostToken := fs.String("host-token", env("WISP_AGENT_HOST_TOKEN", ""), "host agent token for the tunnel handshake")
	wispURL := fs.String("wisp", env("WISP_AGENT_WISP_URL", DefaultWispURL), "local wisp broker base URL")
	wispToken := fs.String("wisp-token", env("WISP_AGENT_WISP_TOKEN", ""), "local wisp app token")
	pingInterval := fs.Duration("ping-interval", DefaultPingInterval, "WebSocket ping interval")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	cfg := Config{
		ManagerURL:   *managerURL,
		HostToken:    *hostToken,
		WispURL:      *wispURL,
		WispToken:    *wispToken,
		PingInterval: *pingInterval,
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate reports whether the configuration is usable.
func (c Config) Validate() error {
	if c.ManagerURL == "" {
		return errors.New("config: manager URL is required (--manager or WISP_AGENT_MANAGER)")
	}
	if c.HostToken == "" {
		return errors.New("config: host token is required (--host-token or WISP_AGENT_HOST_TOKEN)")
	}
	if c.WispURL == "" {
		return errors.New("config: wisp URL is required (--wisp or WISP_AGENT_WISP_URL)")
	}
	if c.PingInterval <= 0 {
		return fmt.Errorf("config: ping interval must be positive, got %s", c.PingInterval)
	}
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
