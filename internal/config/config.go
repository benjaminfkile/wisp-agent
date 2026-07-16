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
	// DefaultSupersedeBackoff is how long the agent waits before reconnecting
	// after the manager closed the tunnel because another connection superseded
	// it (two agents sharing a host token). It is deliberately long — a fast
	// hot-reconnect would fight the other agent in a reconnect storm. A
	// non-positive value disables reconnect after a supersede entirely.
	DefaultSupersedeBackoff = 5 * time.Minute

	// Per-call timeouts for the wisp broker calls made on the lease path. The
	// create path blocks while a lease provisions (clone/build/host can take
	// minutes for heavy images), so operators can raise these ceilings without
	// recompiling. Exec runs a real command, so it gets the most headroom.
	DefaultWispCreateTimeout = 60 * time.Second
	DefaultWispExecTimeout   = 120 * time.Second
	DefaultWispDeleteTimeout = 30 * time.Second
	DefaultWispGetTimeout    = 10 * time.Second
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
	// SupersedeBackoff is how long to wait before reconnecting after the
	// manager superseded this connection with another agent holding the same
	// host token. Normal network drops still reconnect fast; only a
	// server-initiated supersede close waits this long. A non-positive value
	// means the agent stops reconnecting after a supersede (it logs that
	// another agent holds the tunnel and exits the reconnect loop).
	SupersedeBackoff time.Duration
	// WispCreateTimeout bounds the wisp create-contract call (lease.create).
	WispCreateTimeout time.Duration
	// WispExecTimeout bounds the synchronous wisp exec call (exec.run). The
	// streaming-exec path (exec.open) is deliberately not wall-clock bounded.
	WispExecTimeout time.Duration
	// WispDeleteTimeout bounds the wisp delete-contract call (lease.release).
	WispDeleteTimeout time.Duration
	// WispGetTimeout bounds the wisp get-contract call used by the TTL poller.
	WispGetTimeout time.Duration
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
	supersedeBackoff := fs.Duration("supersede-backoff", envDuration("WISP_AGENT_SUPERSEDE_BACKOFF", DefaultSupersedeBackoff),
		"delay before reconnecting after the manager superseded this connection; non-positive stops reconnecting")
	wispCreateTimeout := fs.Duration("wisp-create-timeout", envDuration("WISP_AGENT_CREATE_TIMEOUT", DefaultWispCreateTimeout),
		"timeout for the wisp create-contract call (lease.create)")
	wispExecTimeout := fs.Duration("wisp-exec-timeout", envDuration("WISP_AGENT_EXEC_TIMEOUT", DefaultWispExecTimeout),
		"timeout for the synchronous wisp exec call (exec.run); does not affect streaming exec")
	wispDeleteTimeout := fs.Duration("wisp-delete-timeout", envDuration("WISP_AGENT_DELETE_TIMEOUT", DefaultWispDeleteTimeout),
		"timeout for the wisp delete-contract call (lease.release)")
	wispGetTimeout := fs.Duration("wisp-get-timeout", envDuration("WISP_AGENT_GET_TIMEOUT", DefaultWispGetTimeout),
		"timeout for the wisp get-contract call (TTL poller)")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	cfg := Config{
		ManagerURL:        *managerURL,
		HostToken:         *hostToken,
		WispURL:           *wispURL,
		WispToken:         *wispToken,
		PingInterval:      *pingInterval,
		SupersedeBackoff:  *supersedeBackoff,
		WispCreateTimeout: *wispCreateTimeout,
		WispExecTimeout:   *wispExecTimeout,
		WispDeleteTimeout: *wispDeleteTimeout,
		WispGetTimeout:    *wispGetTimeout,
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

// envDuration reads a duration from the environment, falling back to def when the
// variable is unset or unparseable.
func envDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}
