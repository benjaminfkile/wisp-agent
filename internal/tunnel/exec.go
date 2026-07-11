package tunnel

// Streaming-exec control messages (docs/TUNNEL.md §5, §7). Unlike the synchronous
// exec.run/exec.result pair in lease.go, streaming exec runs a command in a lease
// and pipes its live output back over the tunnel as binary frames (channel 1 =
// stdout, channel 2 = stderr) tagged with the stream sid, governed by the same
// per-stream credit flow control as the interactive shell (§9). These structs
// MUST serialize byte-compatibly with the Wisper (C#) tunnel server: camelCase
// leaseId, snake_case exit_code (it mirrors wisp's exec result). rid/sid are on
// the embedded Envelope.

// ExecOpen (Wisper → agent) starts a streaming command in a lease. The agent runs
// it on the wisp broker in streaming mode and pipes its output back on the sid.
// rid/sid are carried on the Envelope.
type ExecOpen struct {
	Envelope
	LeaseID string `json:"leaseId"`
	Command string `json:"command"`
}

// ExecOpened (agent → Wisper) confirms the streaming exec started and the stream
// is live. It carries the originating rid (and sid) on the Envelope.
type ExecOpened struct {
	Envelope
}

// NewExecOpened builds an exec.opened carrying the request rid and stream sid.
func NewExecOpened(rid, sid uint32) ExecOpened {
	return ExecOpened{Envelope: Envelope{Type: TypeExecOpened, Rid: rid, Sid: sid}}
}

// ExecExit (agent → Wisper) reports the streaming command exited and with what
// code. It is the terminal frame of a streaming exec; sid is on the Envelope.
type ExecExit struct {
	Envelope
	ExitCode int `json:"exit_code"`
}

// NewExecExit builds an exec.exit for the sid with the command's exit code.
func NewExecExit(sid uint32, exitCode int) ExecExit {
	return ExecExit{Envelope: Envelope{Type: TypeExecExit, Sid: sid}, ExitCode: exitCode}
}
