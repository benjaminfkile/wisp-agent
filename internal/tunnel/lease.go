package tunnel

// Lease and synchronous-exec control messages (docs/TUNNEL.md §5). Like the
// handshake messages these MUST serialize byte-compatibly with the Wisper (C#)
// tunnel server: camelCase ids (leaseId, wispContractId) but snake_case for the
// fields that mirror wisp's broker API (ttl_seconds, memory_mb, exit_code). Do
// not "fix" the mixed casing.

// LeaseResources is the per-lease resource request inside a lease.create frame.
// The field names mirror wisp's contract resources block (snake_case).
type LeaseResources struct {
	CPUs     float64 `json:"cpus"`
	MemoryMB int     `json:"memory_mb"`
	Pids     int     `json:"pids"`
	// Gpus is the number of GPUs requested (default 0). Forwarded verbatim to
	// wisp's POST /contracts; the agent never interprets or validates it.
	Gpus int `json:"gpus"`
}

// LeaseFile is one entry in a lease.create files array: a single file wisp
// must write into the container after start and before userdata runs so the
// userdata script can read it. The path is an absolute unix-style path;
// content_base64 is the file's bytes, standard base64. The agent forwards
// each entry verbatim to wisp's POST /contracts and enforces no caps of its
// own: wisp is the enforcer (at most 16 files, 1 MiB total decoded across
// all files, path shape, uniqueness) and returns validation_error on
// violation, which propagates back as a lease.failed frame.
type LeaseFile struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
}

// LeaseCreate (Wisper → agent) asks the host to provision a lease, which the
// bridge maps onto a wisp contract.
type LeaseCreate struct {
	Envelope
	LeaseID    string         `json:"leaseId"`
	Image      string         `json:"image"`
	Network    string         `json:"network"`
	Resources  LeaseResources `json:"resources"`
	TTLSeconds int            `json:"ttl_seconds"`
	Userdata   string         `json:"userdata"`
	// Isolation is an OPTIONAL isolation level ("shared"|"vm"|...) forwarded
	// verbatim to wisp's POST /contracts. Absent/empty means "let wisp pick its
	// default" (shared). It is not a secret; the agent never interprets it.
	Isolation string `json:"isolation,omitempty"`
	// Env is an OPTIONAL, opaque environment map (string→string) forwarded
	// verbatim to wisp's POST /contracts. The agent never interprets it and
	// never logs its values. Absent/empty = current behavior.
	Env map[string]string `json:"env,omitempty"`
	// Files is an OPTIONAL array of files wisp writes into the container after
	// start and before userdata runs, so the userdata script can read them.
	// The agent forwards the array verbatim to wisp's POST /contracts and
	// applies no caps of its own; wisp is the enforcer (per-file / per-lease
	// caps, path shape, uniqueness, base64 validation) and rejects on
	// violation with validation_error. Omitted from the wire when empty.
	Files []LeaseFile `json:"files,omitempty"`
}

// ExecRun (Wisper → agent) runs a single synchronous command in a lease. The
// C# tunnel server (authoritative) sends command as a single shell command line
// string, exactly what the wisp broker's exec endpoint takes as
// {"command": "..."} — not a []string.
type ExecRun struct {
	Envelope
	LeaseID string `json:"leaseId"`
	Command string `json:"command"`
}

// LeaseRelease (Wisper → agent) tears a lease down.
type LeaseRelease struct {
	Envelope
	LeaseID string `json:"leaseId"`
}

// LeaseAccepted (agent → Wisper) acknowledges a lease.create and reports the
// wisp contract it mapped to.
type LeaseAccepted struct {
	Envelope
	LeaseID        string `json:"leaseId"`
	WispContractID string `json:"wispContractId"`
	Status         string `json:"status"`
}

// NewLeaseAccepted builds a lease.accepted carrying the request rid.
func NewLeaseAccepted(rid uint32, leaseID, wispContractID, status string) LeaseAccepted {
	return LeaseAccepted{
		Envelope:       Envelope{Type: TypeLeaseAccepted, Rid: rid},
		LeaseID:        leaseID,
		WispContractID: wispContractID,
		Status:         status,
	}
}

// LeaseReady (agent → Wisper) signals the lease is provisioned and runnable. It
// is unsolicited (no rid): wisp provisions synchronously, so it follows the
// lease.accepted immediately.
type LeaseReady struct {
	Envelope
	LeaseID string `json:"leaseId"`
}

// NewLeaseReady builds a lease.ready frame.
func NewLeaseReady(leaseID string) LeaseReady {
	return LeaseReady{
		Envelope: Envelope{Type: TypeLeaseReady},
		LeaseID:  leaseID,
	}
}

// LeaseFailed (agent → Wisper) reports that a lease.create could not be honored.
type LeaseFailed struct {
	Envelope
	LeaseID string `json:"leaseId"`
	// Code is an OPTIONAL machine-readable failure code the manager can map to a
	// typed error instead of a generic upstream failure (e.g. "at_capacity" when
	// wisp rejects the contract with HTTP 409). Omitted from the wire when empty,
	// in which case only the human-readable Error is carried (current behavior).
	Code  string `json:"code,omitempty"`
	Error string `json:"error"`
}

// NewLeaseFailed builds a lease.failed carrying the request rid. code is an
// OPTIONAL machine-readable failure code ("" omits it from the wire).
func NewLeaseFailed(rid uint32, leaseID, code, errMsg string) LeaseFailed {
	return LeaseFailed{
		Envelope: Envelope{Type: TypeLeaseFailed, Rid: rid},
		LeaseID:  leaseID,
		Code:     code,
		Error:    errMsg,
	}
}

// LeaseReleased (agent → Wisper) confirms a lease.release.
type LeaseReleased struct {
	Envelope
	LeaseID string `json:"leaseId"`
}

// NewLeaseReleased builds a lease.released carrying the request rid.
func NewLeaseReleased(rid uint32, leaseID string) LeaseReleased {
	return LeaseReleased{
		Envelope: Envelope{Type: TypeLeaseReleased, Rid: rid},
		LeaseID:  leaseID,
	}
}

// ExecResult (agent → Wisper) returns a synchronous exec's captured output. A
// non-zero exit_code is a normal result, not a tunnel error.
type ExecResult struct {
	Envelope
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

// NewExecResult builds an exec.result carrying the request rid.
func NewExecResult(rid uint32, stdout, stderr string, exitCode int) ExecResult {
	return ExecResult{
		Envelope: Envelope{Type: TypeExecResult, Rid: rid},
		Stdout:   stdout,
		Stderr:   stderr,
		ExitCode: exitCode,
	}
}

// LeaseEnded (agent → Wisper, unsolicited) reports that a lease ended on the
// host side, e.g. because its TTL expired.
type LeaseEnded struct {
	Envelope
	LeaseID string `json:"leaseId"`
	Reason  string `json:"reason"`
}

// NewLeaseEnded builds an unsolicited lease.ended frame.
func NewLeaseEnded(leaseID, reason string) LeaseEnded {
	return LeaseEnded{
		Envelope: Envelope{Type: TypeLeaseEnded},
		LeaseID:  leaseID,
		Reason:   reason,
	}
}
