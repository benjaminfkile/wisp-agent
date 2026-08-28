package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benjaminfkile/wisp-agent/internal/config"
	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// TestBuildImageCapabilityCapacity asserts a capability built from a GET /images
// fixture carrying a capacity block forwards it field-for-field (snake_case keys
// preserved), and that marshaling the capability re-emits the block on the wire.
func TestBuildImageCapabilityCapacity(t *testing.T) {
	const imagesBody = `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"os": "linux",
		"limits": {"max_ttl_seconds": 3600, "max_cpus": 2, "max_memory_mb": 2048, "pids_limit": 512, "networks": ["none"]},
		"capacity": {"max_contracts": 16, "active_contracts": 3, "total_cpus": 8, "used_cpus": 1.5, "total_memory_mb": 32768, "used_memory_mb": 4096}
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

	if cap.Capacity == nil {
		t.Fatal("capacity block missing from capability")
	}
	c := cap.Capacity
	if c.MaxContracts != 16 || c.ActiveContracts != 3 || c.TotalCPUs != 8 ||
		c.UsedCPUs != 1.5 || c.TotalMemoryMB != 32768 || c.UsedMemoryMB != 4096 {
		t.Fatalf("capacity block = %+v", c)
	}

	// The block survives marshaling back onto the hello wire, field-for-field.
	b, err := json.Marshal(cap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, k := range []string{
		`"capacity":`, `"max_contracts":16`, `"active_contracts":3`,
		`"total_cpus":8`, `"used_cpus":1.5`, `"total_memory_mb":32768`, `"used_memory_mb":4096`,
	} {
		if !strings.Contains(string(b), k) {
			t.Errorf("capability JSON missing capacity key %s\n got: %s", k, b)
		}
	}
}

// TestBuildImageCapabilityCapacityAbsent asserts that a GET /images fixture
// without a capacity block degrades gracefully: the capacity block is nil and
// omitted from the wire (older wisp), while the rest of the capability is
// well-formed.
func TestBuildImageCapabilityCapacityAbsent(t *testing.T) {
	const imagesBody = `{
		"images": ["ubuntu:24.04"],
		"default": "ubuntu:24.04",
		"limits": {"max_ttl_seconds": 3600, "max_cpus": 2, "max_memory_mb": 2048, "pids_limit": 512, "networks": ["none"]}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(imagesBody))
	}))
	defer srv.Close()

	a := New(config.Config{WispURL: srv.URL}, discardLogger())
	cap, err := a.buildHelloCapability(context.Background())
	if err != nil {
		t.Fatalf("buildHelloCapability: %v", err)
	}

	if cap.Capacity != nil {
		t.Fatalf("images without capacity should not report a capacity block, got %+v", cap.Capacity)
	}
	b, err := json.Marshal(cap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), `"capacity"`) {
		t.Errorf("absent capacity must be omitted from the wire\n got: %s", b)
	}
}

// TestCapacityMaxLeasesFromCapacityBlock asserts the hello capacity envelope
// uses wisp's advertised max_contracts as maxLeases when positive, and falls
// back to the hardcoded default otherwise. maxStreams is always the default.
func TestCapacityMaxLeasesFromCapacityBlock(t *testing.T) {
	a := New(config.Config{}, discardLogger())

	// Positive max_contracts overrides the hardcoded maxLeases default.
	withCap := tunnel.Capability{Capacity: &tunnel.CapabilityCapacity{MaxContracts: 42}}
	got := a.capacity(withCap)
	if got.MaxLeases != 42 {
		t.Errorf("maxLeases = %d, want 42 (from max_contracts)", got.MaxLeases)
	}
	if got.MaxStreams != defaultMaxStreams {
		t.Errorf("maxStreams = %d, want default %d", got.MaxStreams, defaultMaxStreams)
	}

	// Absent capacity block: hardcoded fallback.
	if got := a.capacity(tunnel.Capability{}); got.MaxLeases != defaultMaxLeases {
		t.Errorf("maxLeases with no capacity = %d, want default %d", got.MaxLeases, defaultMaxLeases)
	}

	// Present but non-positive max_contracts: hardcoded fallback.
	zero := tunnel.Capability{Capacity: &tunnel.CapabilityCapacity{MaxContracts: 0}}
	if got := a.capacity(zero); got.MaxLeases != defaultMaxLeases {
		t.Errorf("maxLeases with max_contracts=0 = %d, want default %d", got.MaxLeases, defaultMaxLeases)
	}
}
