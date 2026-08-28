package tunnel

// Typed control messages exchanged during the tunnel handshake and steady-state
// keepalive (docs/TUNNEL.md §5). These structs MUST serialize byte-compatibly
// with the Wisper (C#) tunnel server: camelCase at the top level, but
// snake_case inside capability.limits because that block mirrors wisp's
// /images "limits" document verbatim. Do not "fix" the mixed casing.

// CapabilityLimits mirrors the "limits" object from wisp's GET /images response
// (snake_case on the wire, matching the wisp API doc).
type CapabilityLimits struct {
	MaxTTLSeconds int      `json:"max_ttl_seconds"`
	MaxCPUs       float64  `json:"max_cpus"`
	MaxMemoryMB   int      `json:"max_memory_mb"`
	PidsLimit     int      `json:"pids_limit"`
	Networks      []string `json:"networks"`
}

// CapabilityGpuDevice describes one GPU the host's wisp can offer. Field names
// mirror wisp's GET /images "gpu.devices" entries (snake_case on the wire).
type CapabilityGpuDevice struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	VramMB int    `json:"vram_mb"`
}

// CapabilityGpu mirrors the "gpu" object from wisp's GET /images response. The
// agent forwards it verbatim and interprets none of it — wisp is the enforcer.
type CapabilityGpu struct {
	Supported  bool                  `json:"supported"`
	Devices    []CapabilityGpuDevice `json:"devices"`
	MaxGpus    int                   `json:"max_gpus"`
	Isolations []string              `json:"isolations"`
}

// CapabilityCapacity mirrors the "capacity" object from wisp's GET /images
// response (snake_case on the wire). It reports the host's contract/resource
// budgets and current usage. The agent forwards it verbatim and interprets none
// of it — wisp is the enforcer.
type CapabilityCapacity struct {
	MaxContracts    int     `json:"max_contracts"`
	ActiveContracts int     `json:"active_contracts"`
	TotalCPUs       float64 `json:"total_cpus"`
	UsedCPUs        float64 `json:"used_cpus"`
	TotalMemoryMB   int     `json:"total_memory_mb"`
	UsedMemoryMB    int     `json:"used_memory_mb"`
}

// Capability advertises the images and per-lease limits this host's wisp can
// serve. It mirrors the shape of wisp's GET /images response.
type Capability struct {
	Images  []string `json:"images"`
	Default string   `json:"default"`
	// OS is the host container OS ("linux"|"windows") reported by wisp's
	// /images document. Optional: older wisp omits it, in which case it stays
	// empty ("unknown") and the field is dropped from the wire.
	OS     string           `json:"os,omitempty"`
	Limits CapabilityLimits `json:"limits"`
	// IsolationLevels lists the isolation levels this host's wisp can serve
	// (e.g. ["shared","vm"]); DefaultIsolation is the level wisp applies when a
	// lease requests none. Sourced from the "isolation" block of wisp's GET
	// /images document. When that read fails at hello the agent NEVER
	// fabricates a fallback here (wisper-api normalizes an empty list to
	// ["shared"] and persists it, downgrading operator-gated hosts): the hello
	// path retries the probe with backoff and, on exhaustion, drops the
	// WebSocket and redials. In the heartbeat path a failed read omits the
	// entire capability field and sets HostHeartbeat.Status to "degraded" so
	// the manager keeps its last-known posture.
	IsolationLevels  []string `json:"isolation_levels"`
	DefaultIsolation string   `json:"default_isolation"`
	// Gpu is the host's GPU capability block from wisp's GET /images, forwarded
	// upward verbatim. Optional: when wisp is unreachable (the degraded
	// fallback) it stays nil and is dropped from the wire, so the manager reads
	// "no GPU info reported". The agent never interprets it.
	Gpu *CapabilityGpu `json:"gpu,omitempty"`
	// Capacity is the host's contract/resource budget block from wisp's GET
	// /images, forwarded upward verbatim. Optional: older wisp (and the degraded
	// fallback) omit it, in which case it stays nil and is dropped from the wire,
	// so the manager reads "no capacity info reported". The agent never
	// interprets it — wisp is the enforcer.
	Capacity *CapabilityCapacity `json:"capacity,omitempty"`
}

// Capacity is the host's advertised lease/stream ceilings.
type Capacity struct {
	MaxLeases  int `json:"maxLeases"`
	MaxStreams int `json:"maxStreams"`
}

// Hello (agent → Wisper) opens the tunnel: it advertises the protocol version,
// versions, capability, and capacity.
type Hello struct {
	Envelope
	Proto        int        `json:"proto"`
	AgentVersion string     `json:"agentVersion"`
	WispVersion  string     `json:"wispVersion"`
	Capability   Capability `json:"capability"`
	Capacity     Capacity   `json:"capacity"`
}

// NewHello builds a Hello with the current ProtocolVersion and the hello type
// set on its envelope.
func NewHello(agentVersion, wispVersion string, capability Capability, capacity Capacity) Hello {
	return Hello{
		Envelope:     Envelope{Type: TypeHello},
		Proto:        ProtocolVersion,
		AgentVersion: agentVersion,
		WispVersion:  wispVersion,
		Capability:   capability,
		Capacity:     capacity,
	}
}

// HelloAck (Wisper → agent) accepts the tunnel and hands back the operational
// parameters the agent must adopt.
type HelloAck struct {
	Envelope
	Proto              int    `json:"proto"`
	SessionID          string `json:"sessionId"`
	PingIntervalMs     int    `json:"pingIntervalMs"`
	MaxFrameBytes      int    `json:"maxFrameBytes"`
	InitialWindowBytes int    `json:"initialWindowBytes"`
	GraceSeconds       int    `json:"graceSeconds"`
}

// NewHelloAck builds a HelloAck with the current ProtocolVersion and the
// hello.ack type set on its envelope. Primarily useful for tests and the
// server side.
func NewHelloAck(sessionID string, pingIntervalMs, maxFrameBytes, initialWindowBytes, graceSeconds int) HelloAck {
	return HelloAck{
		Envelope:           Envelope{Type: TypeHelloAck},
		Proto:              ProtocolVersion,
		SessionID:          sessionID,
		PingIntervalMs:     pingIntervalMs,
		MaxFrameBytes:      maxFrameBytes,
		InitialWindowBytes: initialWindowBytes,
		GraceSeconds:       graceSeconds,
	}
}

// LeaseStatus is one entry in a host.heartbeat's lease list.
type LeaseStatus struct {
	LeaseID        string `json:"leaseId"`
	WispContractID string `json:"wispContractId"`
	Status         string `json:"status"`
}

// LoadStats is the optional host load snapshot in a host.heartbeat.
type LoadStats struct {
	CPU     float64 `json:"cpu"`
	Mem     float64 `json:"mem"`
	Running int     `json:"running"`
}

// HostHeartbeat (agent → Wisper) reports liveness and lease/load state.
// Capability is optional: when present it refreshes the manager's view of the
// host's images/isolation/gpu/capacity mid-session (docs/TUNNEL.md host.heartbeat).
// The wire shape mirrors Hello.Capability exactly — wisper-api's HostHeartbeat
// parser accepts the same nested block under the "capability" key. When wisp is
// unreachable the field is dropped, so the manager keeps its last-known state
// rather than seeing a fabricated minimal one.
type HostHeartbeat struct {
	Envelope
	// Status is an OPTIONAL host status. When the local wisp broker is
	// unreachable at heartbeat time the agent sets it to "degraded" so the
	// manager can stop routing new leases here instead of watching every
	// lease.create fail one-by-one. Absent when the host is healthy.
	Status     string        `json:"status,omitempty"`
	Leases     []LeaseStatus `json:"leases"`
	Load       *LoadStats    `json:"load,omitempty"`
	Capability *Capability   `json:"capability,omitempty"`
}

// NewHostHeartbeat builds a HostHeartbeat with the host.heartbeat type set. A
// nil leases slice is normalized to an empty (non-null) list. load and
// capability may be nil (both are dropped from the wire when nil).
func NewHostHeartbeat(leases []LeaseStatus, load *LoadStats, capability *Capability) HostHeartbeat {
	if leases == nil {
		leases = []LeaseStatus{}
	}
	return HostHeartbeat{
		Envelope:   Envelope{Type: TypeHostHeartbeat},
		Leases:     leases,
		Load:       load,
		Capability: capability,
	}
}

// Error is a bidirectional error frame. Rid/Sid come from the embedded Envelope
// and are omitted when zero.
type Error struct {
	Envelope
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NewError builds an Error frame with the error type set.
func NewError(code, message string) Error {
	return Error{
		Envelope: Envelope{Type: TypeError},
		Code:     code,
		Message:  message,
	}
}
