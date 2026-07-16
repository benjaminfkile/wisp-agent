package config

import (
	"testing"
	"time"
)

func TestLoadValidWithDefaults(t *testing.T) {
	cfg, err := Load([]string{"--manager", "wss://m/agent", "--host-token", "ht"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ManagerURL != "wss://m/agent" || cfg.HostToken != "ht" {
		t.Fatalf("unexpected fields: %+v", cfg)
	}
	if cfg.WispURL != DefaultWispURL {
		t.Fatalf("WispURL = %q, want default %q", cfg.WispURL, DefaultWispURL)
	}
	if cfg.PingInterval != DefaultPingInterval {
		t.Fatalf("PingInterval = %s, want default %s", cfg.PingInterval, DefaultPingInterval)
	}
	if cfg.SupersedeBackoff != DefaultSupersedeBackoff {
		t.Fatalf("SupersedeBackoff = %s, want default %s", cfg.SupersedeBackoff, DefaultSupersedeBackoff)
	}
	if cfg.WispCreateTimeout != DefaultWispCreateTimeout {
		t.Fatalf("WispCreateTimeout = %s, want default %s", cfg.WispCreateTimeout, DefaultWispCreateTimeout)
	}
	if cfg.WispExecTimeout != DefaultWispExecTimeout {
		t.Fatalf("WispExecTimeout = %s, want default %s", cfg.WispExecTimeout, DefaultWispExecTimeout)
	}
	if cfg.WispDeleteTimeout != DefaultWispDeleteTimeout {
		t.Fatalf("WispDeleteTimeout = %s, want default %s", cfg.WispDeleteTimeout, DefaultWispDeleteTimeout)
	}
	if cfg.WispGetTimeout != DefaultWispGetTimeout {
		t.Fatalf("WispGetTimeout = %s, want default %s", cfg.WispGetTimeout, DefaultWispGetTimeout)
	}
}

func TestLoadWispTimeoutFlags(t *testing.T) {
	cfg, err := Load([]string{
		"--manager", "wss://m", "--host-token", "ht",
		"--wisp-create-timeout", "5m",
		"--wisp-exec-timeout", "10m",
		"--wisp-delete-timeout", "45s",
		"--wisp-get-timeout", "15s",
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WispCreateTimeout != 5*time.Minute {
		t.Fatalf("WispCreateTimeout = %s, want 5m", cfg.WispCreateTimeout)
	}
	if cfg.WispExecTimeout != 10*time.Minute {
		t.Fatalf("WispExecTimeout = %s, want 10m", cfg.WispExecTimeout)
	}
	if cfg.WispDeleteTimeout != 45*time.Second {
		t.Fatalf("WispDeleteTimeout = %s, want 45s", cfg.WispDeleteTimeout)
	}
	if cfg.WispGetTimeout != 15*time.Second {
		t.Fatalf("WispGetTimeout = %s, want 15s", cfg.WispGetTimeout)
	}
}

func TestLoadWispTimeoutEnvFallbackAndFlagPrecedence(t *testing.T) {
	t.Setenv("WISP_AGENT_CREATE_TIMEOUT", "2m")
	t.Setenv("WISP_AGENT_EXEC_TIMEOUT", "3m")
	t.Setenv("WISP_AGENT_DELETE_TIMEOUT", "20s")
	t.Setenv("WISP_AGENT_GET_TIMEOUT", "5s")

	fromEnv, err := Load([]string{"--manager", "wss://m", "--host-token", "ht"})
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if fromEnv.WispCreateTimeout != 2*time.Minute {
		t.Fatalf("WispCreateTimeout = %s, want 2m from env", fromEnv.WispCreateTimeout)
	}
	if fromEnv.WispExecTimeout != 3*time.Minute {
		t.Fatalf("WispExecTimeout = %s, want 3m from env", fromEnv.WispExecTimeout)
	}
	if fromEnv.WispDeleteTimeout != 20*time.Second {
		t.Fatalf("WispDeleteTimeout = %s, want 20s from env", fromEnv.WispDeleteTimeout)
	}
	if fromEnv.WispGetTimeout != 5*time.Second {
		t.Fatalf("WispGetTimeout = %s, want 5s from env", fromEnv.WispGetTimeout)
	}

	// A flag on the command line overrides the environment.
	overridden, err := Load([]string{"--manager", "wss://m", "--host-token", "ht", "--wisp-create-timeout", "9m"})
	if err != nil {
		t.Fatalf("Load with flag override: %v", err)
	}
	if overridden.WispCreateTimeout != 9*time.Minute {
		t.Fatalf("WispCreateTimeout = %s, want 9m (flag over env)", overridden.WispCreateTimeout)
	}
}

func TestLoadSupersedeBackoffFlagAndEnv(t *testing.T) {
	cfg, err := Load([]string{"--manager", "wss://m", "--host-token", "ht", "--supersede-backoff", "0"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SupersedeBackoff != 0 {
		t.Fatalf("SupersedeBackoff = %s, want 0 (stop reconnecting)", cfg.SupersedeBackoff)
	}

	t.Setenv("WISP_AGENT_SUPERSEDE_BACKOFF", "90s")
	fromEnv, err := Load([]string{"--manager", "wss://m", "--host-token", "ht"})
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if fromEnv.SupersedeBackoff != 90*time.Second {
		t.Fatalf("SupersedeBackoff = %s, want 90s from env", fromEnv.SupersedeBackoff)
	}
}

func TestLoadRequiresManagerAndToken(t *testing.T) {
	if _, err := Load([]string{"--host-token", "ht"}); err == nil {
		t.Fatal("expected error when manager URL is missing")
	}
	if _, err := Load([]string{"--manager", "wss://m"}); err == nil {
		t.Fatal("expected error when host token is missing")
	}
}

func TestEnvFallbackAndFlagPrecedence(t *testing.T) {
	t.Setenv("WISP_AGENT_MANAGER", "wss://env/agent")
	t.Setenv("WISP_AGENT_HOST_TOKEN", "envtok")

	fromEnv, err := Load(nil)
	if err != nil {
		t.Fatalf("Load(nil) with env: %v", err)
	}
	if fromEnv.ManagerURL != "wss://env/agent" || fromEnv.HostToken != "envtok" {
		t.Fatalf("env not applied: %+v", fromEnv)
	}

	overridden, err := Load([]string{"--manager", "wss://flag/agent"})
	if err != nil {
		t.Fatalf("Load with flag override: %v", err)
	}
	if overridden.ManagerURL != "wss://flag/agent" {
		t.Fatalf("flag should override env, got %q", overridden.ManagerURL)
	}
}

func TestValidateRejectsNonPositivePing(t *testing.T) {
	c := Config{ManagerURL: "wss://m", HostToken: "t", WispURL: DefaultWispURL, PingInterval: 0}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for non-positive ping interval")
	}
}
