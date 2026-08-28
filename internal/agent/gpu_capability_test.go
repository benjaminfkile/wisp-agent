package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

// TestBuildImageCapabilityGpu asserts a hello built from a GET /images fixture
// that carries a gpu block forwards it field-for-field, and that marshaling the
// resulting capability re-emits the block on the wire.
func TestBuildImageCapabilityGpu(t *testing.T) {
	const imagesBody = `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"os": "linux",
		"limits": {"max_ttl_seconds": 3600, "max_cpus": 2, "max_memory_mb": 2048, "pids_limit": 512, "networks": ["none"]},
		"gpu": {"supported": true, "devices": [{"id": "GPU-0", "class": "nvidia", "vram_mb": 24576}], "max_gpus": 2, "isolations": ["vm"]}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/images" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(imagesBody))
	}))
	defer srv.Close()

	a := New(config.Config{WispURL: srv.URL}, discardLogger())
	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}

	if cap.Gpu == nil {
		t.Fatal("gpu block missing from capability")
	}
	if !cap.Gpu.Supported || cap.Gpu.MaxGpus != 2 {
		t.Fatalf("gpu supported/max = %+v", cap.Gpu)
	}
	if len(cap.Gpu.Isolations) != 1 || cap.Gpu.Isolations[0] != "vm" {
		t.Fatalf("gpu isolations = %+v", cap.Gpu.Isolations)
	}
	if len(cap.Gpu.Devices) != 1 {
		t.Fatalf("gpu devices = %+v", cap.Gpu.Devices)
	}
	if d := cap.Gpu.Devices[0]; d.ID != "GPU-0" || d.Class != "nvidia" || d.VramMB != 24576 {
		t.Fatalf("gpu device = %+v", d)
	}

	// The block survives marshaling back onto the hello wire, field-for-field.
	b, err := json.Marshal(cap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, k := range []string{`"gpu":`, `"supported":true`, `"id":"GPU-0"`, `"vram_mb":24576`, `"max_gpus":2`, `"isolations":["vm"]`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("capability JSON missing gpu key %s\n got: %s", k, b)
		}
	}
}

// TestBuildImageCapabilityGpuOnWispDownErrors is the task #190 counterpart to
// the former fallback test: buildHelloCapability MUST return an error on
// wisp-down instead of fabricating a capability with an empty isolation block
// (or any block at all). The old fabricated-fallback path silently downgraded
// operator-gated hosts at hello because wisper-api normalizes an empty
// isolation list to ["shared"] and persists it. The new contract is: if the
// probe cannot succeed after the bounded retry, the caller drops the
// WebSocket and redials, so no hello is ever sent with a fabricated capability.
func TestBuildImageCapabilityGpuOnWispDownErrors(t *testing.T) {
	// A server that is created then closed yields a valid-but-dead URL, so
	// every /images probe fails (connection refused) and the retry sequence
	// exhausts, surfacing an error to the caller.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	a := New(config.Config{WispURL: url}, discardLogger())
	_, err := a.buildHelloCapability(context.Background())
	if err == nil {
		t.Fatal("buildHelloCapability on wisp-down: err = nil, want non-nil (agent must not fabricate a capability at hello)")
	}
}
