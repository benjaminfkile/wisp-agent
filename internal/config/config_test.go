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
