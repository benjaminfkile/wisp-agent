// Package config loads wisp-agent configuration from command-line flags, the
// environment, and a persisted per-user JSON file. Precedence is
// flag > environment > file > built-in default.
package config

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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

	// DefaultControlPort is the loopback port the local control server binds to
	// (used by the control UI; see task #427). It is persisted so a host keeps a
	// stable control endpoint across restarts.
	DefaultControlPort = 4600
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
	// HostName is the advertised host name sent in the tunnel hello. Empty means
	// "unknown".
	HostName string
	// ControlPort is the loopback port the local control server binds to.
	ControlPort int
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
//
// Load is the flag/env-only entry point (no persisted file) and is retained for
// back-compat. New callers that want file-backed defaults use LoadRuntime.
func Load(args []string) (Config, error) {
	cfg, err := parse(args, FileConfig{})
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadRuntime parses configuration layering flags/env over the persisted file
// values, over the built-in defaults (flag > env > file > default). Unlike Load,
// it does not require a manager URL or host token: the agent may run idle until
// those are supplied at runtime (e.g. via the control API). It still validates
// the always-present fields (wisp URL, ping interval).
func LoadRuntime(args []string, fc FileConfig) (Config, error) {
	cfg, err := parse(args, fc)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.validateRuntime(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parse builds a Config from args, using fc's non-empty values as the defaults
// beneath the environment and command-line flags.
func parse(args []string, fc FileConfig) (Config, error) {
	fs := flag.NewFlagSet("wisp-agent", flag.ContinueOnError)
	managerURL := fs.String("manager", env("WISP_AGENT_MANAGER", fc.ManagerURL), "Wisper manager tunnel URL (wss://...)")
	hostToken := fs.String("host-token", env("WISP_AGENT_HOST_TOKEN", fc.HostToken), "host agent token for the tunnel handshake")
	wispURL := fs.String("wisp", env("WISP_AGENT_WISP_URL", firstNonEmpty(fc.WispURL, DefaultWispURL)), "local wisp broker base URL")
	wispToken := fs.String("wisp-token", env("WISP_AGENT_WISP_TOKEN", fc.WispToken), "local wisp app token")
	hostName := fs.String("host-name", env("WISP_AGENT_HOST_NAME", fc.HostName), "advertised host name for the tunnel hello")
	controlPort := fs.Int("control-port", envInt("WISP_AGENT_CONTROL_PORT", firstPositive(fc.ControlPort, DefaultControlPort)), "loopback control server port")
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

	return Config{
		ManagerURL:        *managerURL,
		HostToken:         *hostToken,
		WispURL:           *wispURL,
		WispToken:         *wispToken,
		HostName:          *hostName,
		ControlPort:       *controlPort,
		PingInterval:      *pingInterval,
		SupersedeBackoff:  *supersedeBackoff,
		WispCreateTimeout: *wispCreateTimeout,
		WispExecTimeout:   *wispExecTimeout,
		WispDeleteTimeout: *wispDeleteTimeout,
		WispGetTimeout:    *wispGetTimeout,
	}, nil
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

// validateRuntime checks only the fields that must always be present for the
// process to run, even while idle (no tunnel). The manager URL and host token
// are intentionally optional here — the supervisor validates them before it
// dials.
func (c Config) validateRuntime() error {
	if c.WispURL == "" {
		return errors.New("config: wisp URL is required (--wisp or WISP_AGENT_WISP_URL)")
	}
	if c.PingInterval <= 0 {
		return fmt.Errorf("config: ping interval must be positive, got %s", c.PingInterval)
	}
	return nil
}

// FileConfig is the persisted, user-editable subset of the agent configuration.
// It is stored as JSON at the path returned by ConfigFilePath and provides the
// defaults beneath the environment and command-line flags.
type FileConfig struct {
	ManagerURL  string `json:"managerUrl"`
	WispURL     string `json:"wispUrl"`
	WispToken   string `json:"wispToken"`
	HostToken   string `json:"hostToken"`
	HostName    string `json:"hostName"`
	ControlPort int    `json:"controlPort"`
}

// ConfigFilePath returns the stable per-user path of the agent config file:
// <os.UserConfigDir>/wisp-agent/config.json, falling back to
// <home>/.wisp-agent/config.json when the user config dir is unavailable.
func ConfigFilePath() (string, error) {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "wisp-agent", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: cannot determine a config directory: %w", err)
	}
	return filepath.Join(home, ".wisp-agent", "config.json"), nil
}

// LoadFile reads the persisted FileConfig from ConfigFilePath. A missing file is
// not an error: it returns the zero FileConfig so first-run agents start from the
// built-in defaults.
func LoadFile() (FileConfig, error) {
	path, err := ConfigFilePath()
	if err != nil {
		return FileConfig{}, err
	}
	return loadFileFrom(path)
}

func loadFileFrom(path string) (FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return FileConfig{}, nil
		}
		return FileConfig{}, fmt.Errorf("config: read %s: %w", path, err)
	}
	var fc FileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return FileConfig{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return fc, nil
}

// Save writes fc to ConfigFilePath atomically with 0600 permissions, creating the
// parent directory as needed.
func Save(fc FileConfig) error {
	path, err := ConfigFilePath()
	if err != nil {
		return err
	}
	return saveFileTo(path, fc)
}

func saveFileTo(path string, fc FileConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("config: create %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return fmt.Errorf("config: marshal: %w", err)
	}
	data = append(data, '\n')

	// Write to a sibling temp file then rename, so a crash mid-write never leaves
	// a truncated config in place.
	tmp, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return fmt.Errorf("config: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("config: write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("config: rename temp file: %w", err)
	}
	committed = true
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envInt reads an integer from the environment, falling back to def when the
// variable is unset or unparseable.
func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// firstNonEmpty returns v if non-empty, else def.
func firstNonEmpty(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

// firstPositive returns v if positive, else def.
func firstPositive(v, def int) int {
	if v > 0 {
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
