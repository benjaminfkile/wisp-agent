package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestHelloJSONKeys guards the exact wire keys against drift from the C# server.
// Note the intentional mixed casing: camelCase at the top level, snake_case
// inside capability.limits.
func TestHelloJSONKeys(t *testing.T) {
	h := NewHello("0.1.0-dev", "unknown",
		Capability{
			Images:  []string{"ubuntu:24.04"},
			Default: "ubuntu:24.04",
			OS:      "linux",
			Limits: CapabilityLimits{
				MaxTTLSeconds: 3600,
				MaxCPUs:       2,
				MaxMemoryMB:   2048,
				PidsLimit:     512,
				Networks:      []string{"none"},
			},
		},
		Capacity{MaxLeases: 10, MaxStreams: 64},
	)

	b, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)

	wantKeys := []string{
		`"t":"hello"`,
		`"proto":`,
		`"agentVersion":`,
		`"wispVersion":`,
		`"capability":`,
		`"images":`,
		`"default":`,
		`"os":"linux"`,
		`"limits":`,
		`"max_ttl_seconds":`,
		`"max_cpus":`,
		`"max_memory_mb":`,
		`"pids_limit":`,
		`"networks":`,
		`"capacity":`,
		`"maxLeases":`,
		`"maxStreams":`,
	}
	for _, k := range wantKeys {
		if !strings.Contains(s, k) {
			t.Errorf("hello JSON missing key %s\n got: %s", k, s)
		}
	}
	// The snake_case block must NOT leak camelCase variants.
	for _, bad := range []string{`"maxTtlSeconds"`, `"maxCpus"`, `"maxMemoryMb"`, `"pidsLimit"`} {
		if strings.Contains(s, bad) {
			t.Errorf("hello JSON contains forbidden camelCase key %s", bad)
		}
	}
}

func TestHelloRoundTrip(t *testing.T) {
	in := NewHello("v1", "w1",
		Capability{Images: []string{"a"}, Default: "a", Limits: CapabilityLimits{MaxCPUs: 1.5, Networks: []string{"none"}}},
		Capacity{MaxLeases: 3, MaxStreams: 9},
	)
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Hello
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Type != TypeHello || out.Proto != ProtocolVersion {
		t.Fatalf("envelope/proto lost: %+v", out)
	}
	if out.Capability.Limits.MaxCPUs != 1.5 || out.Capacity.MaxStreams != 9 {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
}

// TestHelloCapabilityOSOmitempty verifies the container OS is carried when
// present and dropped from the wire when empty (back-compat with older wisp
// that doesn't report os).
func TestHelloCapabilityOSOmitempty(t *testing.T) {
	// Present: os travels on the wire and round-trips.
	withOS := NewHello("v1", "w1",
		Capability{Images: []string{"a"}, Default: "a", OS: "windows", Limits: CapabilityLimits{Networks: []string{"none"}}},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err := json.Marshal(withOS)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"os":"windows"`) {
		t.Errorf("hello JSON missing os key\n got: %s", b)
	}
	var out Hello
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Capability.OS != "windows" {
		t.Errorf("os not round-tripped: %q", out.Capability.OS)
	}

	// Absent: an empty os is omitted so the wire stays byte-compatible with the
	// pre-os C# server.
	noOS := NewHello("v1", "w1",
		Capability{Images: []string{"a"}, Default: "a", Limits: CapabilityLimits{Networks: []string{"none"}}},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err = json.Marshal(noOS)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), `"os"`) {
		t.Errorf("empty os must be omitted from the wire\n got: %s", b)
	}
}

// TestHelloCapabilityGpu verifies the gpu block is carried field-for-field when
// present and dropped from the wire (the degraded fallback) when nil.
func TestHelloCapabilityGpu(t *testing.T) {
	// Present: the whole gpu object travels on the wire and round-trips.
	withGpu := NewHello("v1", "w1",
		Capability{
			Images:  []string{"a"},
			Default: "a",
			Limits:  CapabilityLimits{Networks: []string{"none"}},
			Gpu: &CapabilityGpu{
				Supported:  true,
				Devices:    []CapabilityGpuDevice{{ID: "GPU-0", Class: "nvidia", VramMB: 24576}},
				MaxGpus:    2,
				Isolations: []string{"vm"},
			},
		},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err := json.Marshal(withGpu)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, k := range []string{
		`"gpu":`, `"supported":true`, `"devices":`, `"id":"GPU-0"`,
		`"class":"nvidia"`, `"vram_mb":24576`, `"max_gpus":2`, `"isolations":["vm"]`,
	} {
		if !strings.Contains(s, k) {
			t.Errorf("hello JSON missing gpu key %s\n got: %s", k, s)
		}
	}
	var out Hello
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	g := out.Capability.Gpu
	if g == nil || !g.Supported || g.MaxGpus != 2 || len(g.Devices) != 1 || g.Devices[0].VramMB != 24576 {
		t.Fatalf("gpu not round-tripped: %+v", g)
	}

	// Absent: a nil gpu is omitted so the wire stays byte-compatible with a
	// host that reports no GPU info (the wisp-unreachable fallback).
	noGpu := NewHello("v1", "w1",
		Capability{Images: []string{"a"}, Default: "a", Limits: CapabilityLimits{Networks: []string{"none"}}},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err = json.Marshal(noGpu)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), `"gpu"`) {
		t.Errorf("nil gpu must be omitted from the wire\n got: %s", b)
	}
}

// TestHelloCapabilityCapacity verifies the capacity block is carried
// field-for-field (snake_case keys pinned) when present and dropped from the
// wire (older wisp / the degraded fallback) when nil.
func TestHelloCapabilityCapacity(t *testing.T) {
	// Present: the whole capacity object travels on the wire and round-trips.
	withCap := NewHello("v1", "w1",
		Capability{
			Images:  []string{"a"},
			Default: "a",
			Limits:  CapabilityLimits{Networks: []string{"none"}},
			Capacity: &CapabilityCapacity{
				MaxContracts:    16,
				ActiveContracts: 3,
				TotalCPUs:       8,
				UsedCPUs:        1.5,
				TotalMemoryMB:   32768,
				UsedMemoryMB:    4096,
			},
		},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err := json.Marshal(withCap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, k := range []string{
		`"capacity":`, `"max_contracts":16`, `"active_contracts":3`,
		`"total_cpus":8`, `"used_cpus":1.5`, `"total_memory_mb":32768`, `"used_memory_mb":4096`,
	} {
		if !strings.Contains(s, k) {
			t.Errorf("hello JSON missing capacity key %s\n got: %s", k, s)
		}
	}
	var out Hello
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	c := out.Capability.Capacity
	if c == nil || c.MaxContracts != 16 || c.ActiveContracts != 3 || c.TotalCPUs != 8 ||
		c.UsedCPUs != 1.5 || c.TotalMemoryMB != 32768 || c.UsedMemoryMB != 4096 {
		t.Fatalf("capacity not round-tripped: %+v", c)
	}

	// Absent: a nil capacity is omitted so the wire stays byte-compatible with a
	// host that reports no capacity info (older wisp / the wisp-unreachable
	// fallback). Note the top-level hello "capacity" envelope still appears.
	noCap := NewHello("v1", "w1",
		Capability{Images: []string{"a"}, Default: "a", Limits: CapabilityLimits{Networks: []string{"none"}}},
		Capacity{MaxLeases: 1, MaxStreams: 1},
	)
	b, err = json.Marshal(noCap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), `"max_contracts"`) {
		t.Errorf("nil capacity block must be omitted from the wire\n got: %s", b)
	}
}

func TestHelloAckJSONKeys(t *testing.T) {
	ack := NewHelloAck("sess-1", 30000, 65536, 262144, 30)
	b, err := json.Marshal(ack)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, k := range []string{
		`"t":"hello.ack"`, `"proto":`, `"sessionId":`, `"pingIntervalMs":`,
		`"maxFrameBytes":`, `"initialWindowBytes":`, `"graceSeconds":`,
	} {
		if !strings.Contains(s, k) {
			t.Errorf("hello.ack JSON missing key %s\n got: %s", k, s)
		}
	}
}

func TestHostHeartbeatLoadOmitempty(t *testing.T) {
	// Nil load and nil capability are both omitted; nil leases normalizes to [].
	hb := NewHostHeartbeat(nil, nil, nil)
	b, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"t":"host.heartbeat"`) {
		t.Errorf("missing type: %s", s)
	}
	if !strings.Contains(s, `"leases":[]`) {
		t.Errorf("nil leases should marshal to []: %s", s)
	}
	if strings.Contains(s, `"load"`) {
		t.Errorf("nil load should be omitted: %s", s)
	}
	if strings.Contains(s, `"capability"`) {
		t.Errorf("nil capability should be omitted: %s", s)
	}

	// Present load is emitted with its keys.
	hb = NewHostHeartbeat(
		[]LeaseStatus{{LeaseID: "l1", WispContractID: "c1", Status: "ready"}},
		&LoadStats{CPU: 0.5, Mem: 0.25, Running: 2},
		nil,
	)
	b, _ = json.Marshal(hb)
	s = string(b)
	for _, k := range []string{`"load":`, `"cpu":`, `"mem":`, `"running":`, `"leaseId":`, `"wispContractId":`, `"status":`} {
		if !strings.Contains(s, k) {
			t.Errorf("host.heartbeat missing key %s\n got: %s", k, s)
		}
	}
}

// TestHostHeartbeatCapabilityWireShape pins the wire shape wisper-api's
// HostHeartbeat parser accepts: an optional top-level "capability" block whose
// nested keys match hello.capability byte-for-byte, so a mid-session refresh
// deserializes into the same server-side type as the handshake block.
func TestHostHeartbeatCapabilityWireShape(t *testing.T) {
	cap := &Capability{
		Images:           []string{"ubuntu:24.04"},
		Default:          "ubuntu:24.04",
		OS:               "linux",
		Limits:           CapabilityLimits{MaxTTLSeconds: 3600, MaxCPUs: 2, MaxMemoryMB: 2048, PidsLimit: 512, Networks: []string{"none"}},
		IsolationLevels:  []string{"shared", "vm"},
		DefaultIsolation: "shared",
		Capacity: &CapabilityCapacity{
			MaxContracts: 16, ActiveContracts: 3, TotalCPUs: 8, UsedCPUs: 1.5,
			TotalMemoryMB: 32768, UsedMemoryMB: 4096,
		},
	}
	hb := NewHostHeartbeat(nil, nil, cap)
	b, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, k := range []string{
		`"t":"host.heartbeat"`, `"capability":`, `"images":["ubuntu:24.04"]`,
		`"default":"ubuntu:24.04"`, `"os":"linux"`, `"limits":`,
		`"max_ttl_seconds":3600`, `"max_cpus":2`, `"max_memory_mb":2048`,
		`"pids_limit":512`, `"networks":["none"]`,
		`"isolation_levels":["shared","vm"]`, `"default_isolation":"shared"`,
		`"capacity":`, `"max_contracts":16`, `"active_contracts":3`,
		`"total_cpus":8`, `"used_cpus":1.5`, `"total_memory_mb":32768`, `"used_memory_mb":4096`,
	} {
		if !strings.Contains(s, k) {
			t.Errorf("host.heartbeat capability missing %s\n got: %s", k, s)
		}
	}
	// Round-trip: the block reappears intact on decode.
	var out HostHeartbeat
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Capability == nil || out.Capability.Capacity == nil {
		t.Fatalf("capability lost on round-trip: %+v", out.Capability)
	}
	if out.Capability.Capacity.MaxContracts != 16 || out.Capability.Capacity.UsedCPUs != 1.5 {
		t.Fatalf("capacity fields lost: %+v", out.Capability.Capacity)
	}
	if out.Capability.DefaultIsolation != "shared" {
		t.Fatalf("isolation fields lost: %+v", out.Capability)
	}
}

// TestExecRunCommandIsString is a regression guard for the wire mismatch caught
// by cross-repo integration: the C# tunnel server sends exec.run's command as a
// single JSON string (a shell command line), not a []string. Unmarshaling the
// exact frame the server emits must populate Command as that one string, and a
// round-trip must re-emit "command" as a JSON string (not an array).
func TestExecRunCommandIsString(t *testing.T) {
	const wire = `{"t":"exec.run","rid":7,"leaseId":"lease_x","command":"echo hi; whoami"}`

	var run ExecRun
	if err := json.Unmarshal([]byte(wire), &run); err != nil {
		t.Fatalf("unmarshal exec.run: %v", err)
	}
	if run.Type != TypeExecRun {
		t.Fatalf("type = %q, want %q", run.Type, TypeExecRun)
	}
	if run.Rid != 7 || run.LeaseID != "lease_x" {
		t.Fatalf("envelope/leaseId lost: %+v", run)
	}
	if run.Command != "echo hi; whoami" {
		t.Fatalf("command = %q, want single string %q", run.Command, "echo hi; whoami")
	}

	b, err := json.Marshal(run)
	if err != nil {
		t.Fatalf("marshal exec.run: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"command":"echo hi; whoami"`) {
		t.Errorf("command must marshal as a JSON string: %s", s)
	}
	if strings.Contains(s, `"command":[`) {
		t.Errorf("command must not marshal as a JSON array: %s", s)
	}
}

func TestErrorFrameOmitsZeroRidSid(t *testing.T) {
	b, err := json.Marshal(NewError("bad_request", "nope"))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"t":"error"`) || !strings.Contains(s, `"code":"bad_request"`) || !strings.Contains(s, `"message":"nope"`) {
		t.Errorf("error frame keys wrong: %s", s)
	}
	if strings.Contains(s, `"rid"`) || strings.Contains(s, `"sid"`) {
		t.Errorf("zero rid/sid should be omitted: %s", s)
	}

	// Non-zero rid/sid appear.
	e := NewError("stream_error", "boom")
	e.Rid = 7
	e.Sid = 9
	b, _ = json.Marshal(e)
	s = string(b)
	if !strings.Contains(s, `"rid":7`) || !strings.Contains(s, `"sid":9`) {
		t.Errorf("non-zero rid/sid should be present: %s", s)
	}
}
