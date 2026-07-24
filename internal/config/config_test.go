package config

import (
	"os"
	"runtime"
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

// isolateConfigHome points ConfigFilePath at a fresh temp dir so file tests never
// touch the real user config directory. On Linux os.UserConfigDir honours
// XDG_CONFIG_HOME.
func isolateConfigHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir) // Linux
	t.Setenv("HOME", dir)            // macOS (~/Library/Application Support)
	t.Setenv("AppData", dir)         // Windows (os.UserConfigDir reads %AppData%)
}

func TestSaveLoadFileRoundTrip(t *testing.T) {
	isolateConfigHome(t)

	want := FileConfig{
		ManagerURL:  "wss://m/agent",
		WispURL:     "http://127.0.0.1:9090",
		WispToken:   "wt",
		HostToken:   "ht",
		HostName:    "host-1",
		ControlPort: 4600,
	}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := LoadFile()
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, want)
	}

	// The file must be written 0600.
	path, err := ConfigFilePath()
	if err != nil {
		t.Fatalf("ConfigFilePath: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	// Windows maps Go's 0600 to 0666 (NTFS has no Unix perm bits), so only
	// assert the exact Unix permission on non-Windows platforms.
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("config file perm = %v, want 0600", perm)
		}
	}
}

func TestLoadFileMissingIsZero(t *testing.T) {
	isolateConfigHome(t)

	got, err := LoadFile()
	if err != nil {
		t.Fatalf("LoadFile on missing file: %v", err)
	}
	if got != (FileConfig{}) {
		t.Fatalf("missing file should yield zero FileConfig, got %+v", got)
	}
}

func TestLoadRuntimeUsesFileValues(t *testing.T) {
	fc := FileConfig{
		ManagerURL:  "wss://file/agent",
		WispURL:     "http://file:8081",
		WispToken:   "file-wt",
		HostToken:   "file-ht",
		HostName:    "file-host",
		ControlPort: 5555,
	}
	cfg, err := LoadRuntime(nil, fc)
	if err != nil {
		t.Fatalf("LoadRuntime: %v", err)
	}
	if cfg.ManagerURL != fc.ManagerURL || cfg.WispURL != fc.WispURL ||
		cfg.WispToken != fc.WispToken || cfg.HostToken != fc.HostToken ||
		cfg.HostName != fc.HostName || cfg.ControlPort != fc.ControlPort {
		t.Fatalf("file values not applied: %+v", cfg)
	}
}

func TestLoadRuntimeFlagAndEnvOverrideFile(t *testing.T) {
	fc := FileConfig{
		ManagerURL:  "wss://file/agent",
		WispURL:     "http://file:8081",
		HostToken:   "file-ht",
		ControlPort: 5555,
	}

	// A flag beats the file value; unspecified fields still come from the file.
	overridden, err := LoadRuntime([]string{"--manager", "wss://flag/agent", "--control-port", "6001"}, fc)
	if err != nil {
		t.Fatalf("LoadRuntime with flags: %v", err)
	}
	if overridden.ManagerURL != "wss://flag/agent" {
		t.Fatalf("flag should override file manager, got %q", overridden.ManagerURL)
	}
	if overridden.ControlPort != 6001 {
		t.Fatalf("flag should override file control port, got %d", overridden.ControlPort)
	}
	if overridden.WispURL != fc.WispURL || overridden.HostToken != fc.HostToken {
		t.Fatalf("unspecified fields should stay from file: %+v", overridden)
	}

	// The environment beats the file, and a flag still beats the environment.
	t.Setenv("WISP_AGENT_MANAGER", "wss://env/agent")
	t.Setenv("WISP_AGENT_HOST_TOKEN", "env-ht")
	fromEnv, err := LoadRuntime(nil, fc)
	if err != nil {
		t.Fatalf("LoadRuntime with env: %v", err)
	}
	if fromEnv.ManagerURL != "wss://env/agent" || fromEnv.HostToken != "env-ht" {
		t.Fatalf("env should override file: %+v", fromEnv)
	}
	flagOverEnv, err := LoadRuntime([]string{"--manager", "wss://flag/agent"}, fc)
	if err != nil {
		t.Fatalf("LoadRuntime flag over env: %v", err)
	}
	if flagOverEnv.ManagerURL != "wss://flag/agent" {
		t.Fatalf("flag should override env, got %q", flagOverEnv.ManagerURL)
	}
}

func TestLoadRuntimeAllowsMissingManagerAndToken(t *testing.T) {
	// Idle mode: no manager URL or host token yet. LoadRuntime must not fail.
	cfg, err := LoadRuntime(nil, FileConfig{})
	if err != nil {
		t.Fatalf("LoadRuntime idle: %v", err)
	}
	if cfg.ManagerURL != "" || cfg.HostToken != "" {
		t.Fatalf("expected empty manager/host token, got %+v", cfg)
	}
	if cfg.WispURL != DefaultWispURL {
		t.Fatalf("WispURL = %q, want default", cfg.WispURL)
	}
	if cfg.ControlPort != DefaultControlPort {
		t.Fatalf("ControlPort = %d, want default %d", cfg.ControlPort, DefaultControlPort)
	}
}

func TestLoadStillRequiresManagerAndToken(t *testing.T) {
	// Back-compat: the flag/env-only Load keeps its strict validation.
	if _, err := Load(nil); err == nil {
		t.Fatal("expected Load to require manager and host token")
	}
}
