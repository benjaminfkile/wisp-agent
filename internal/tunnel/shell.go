package tunnel

// Interactive-shell and per-stream flow-control messages (docs/TUNNEL.md §6, §9).
// Like the other control messages these MUST serialize byte-compatibly with the
// Wisper (C#) tunnel server. The stream id (sid) and request id (rid) live on the
// embedded Envelope (json "sid"/"rid"), so the concrete structs below only add
// their own payload fields. camelCase ids (leaseId), plain lower-case for the
// PTY geometry and byte counters.

// ShellOpen (Wisper → agent) asks the host to open an interactive shell against a
// lease. The agent maps it onto the wisp broker's shell WebSocket for the lease's
// contract. rid/sid are carried on the Envelope.
type ShellOpen struct {
	Envelope
	LeaseID string `json:"leaseId"`
	Cols    int    `json:"cols"`
	Rows    int    `json:"rows"`
}

// ShellOpened (agent → Wisper) confirms the shell WebSocket was dialed and the
// stream is live. It carries the originating rid (and sid) on the Envelope.
type ShellOpened struct {
	Envelope
}

// NewShellOpened builds a shell.opened carrying the request rid and stream sid.
func NewShellOpened(rid, sid uint32) ShellOpened {
	return ShellOpened{Envelope: Envelope{Type: TypeShellOpened, Rid: rid, Sid: sid}}
}

// ShellResize (Wisper → agent) forwards a terminal resize for an open shell. sid
// is on the Envelope.
type ShellResize struct {
	Envelope
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// StreamCredit (bidirectional) replenishes a stream's send window: the receiver
// may send Bytes more bytes on the sid before it must wait for further credit
// (docs/TUNNEL.md §9). sid is on the Envelope.
type StreamCredit struct {
	Envelope
	Bytes int `json:"bytes"`
}

// NewStreamCredit builds a stream.credit granting bytes on the sid.
func NewStreamCredit(sid uint32, bytes int) StreamCredit {
	return StreamCredit{Envelope: Envelope{Type: TypeStreamCredit, Sid: sid}, Bytes: bytes}
}

// StreamClose (Wisper → agent) asks the host to tear a stream down. sid is on the
// Envelope.
type StreamClose struct {
	Envelope
}

// StreamClosed (agent → Wisper) reports a stream has ended and why. Reasons used
// by the shell bridge: "closed" (peer-requested), "eof" (shell exited),
// "open_failed" (dial failed), "flow_violation" (peer over-granted credit). sid
// is on the Envelope.
type StreamClosed struct {
	Envelope
	Reason string `json:"reason"`
}

// NewStreamClosed builds a stream.closed for the sid with the given reason.
func NewStreamClosed(sid uint32, reason string) StreamClosed {
	return StreamClosed{Envelope: Envelope{Type: TypeStreamClosed, Sid: sid}, Reason: reason}
}
