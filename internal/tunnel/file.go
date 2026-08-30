package tunnel

// File-download control messages (docs/TUNNEL.md §5). A file.read is a
// manager->agent request that streams the contents of a single file living
// inside a lease's container back over the tunnel as binary frames (channel 1
// = stdout, the same channel streaming exec uses), governed by the SAME
// per-stream credit flow control (§9), terminated by a file.eof control
// frame. Errors map to the standard rid error frame (codes: not_found,
// file_too_large, wisp_error). These structs MUST serialize byte-compatibly
// with the Wisper (C#) tunnel server: camelCase leaseId, snake_case for
// fields that mirror wisp's API. rid/sid are on the embedded Envelope.

// FileRead (Wisper -> agent) asks the agent to stream a lease file back over
// the tunnel. The agent resolves the lease to its wisp contract and calls
// wisp's GET /contracts/{id}/files?path=<Path>; success is answered by
// file.opened{rid, sid, size?} followed by the raw bytes as binary frames on
// the stdout channel tagged with the sid, ending in file.eof{sid}. Any
// failure surfaces as an error frame carrying the rid.
type FileRead struct {
	Envelope
	LeaseID string `json:"leaseId"`
	Path    string `json:"path"`
}

// FileOpened (agent -> Wisper) confirms the file open succeeded and the byte
// stream is live on the sid. Size mirrors wisp's Content-Length when
// available; it is omitted from the wire when unknown (chunked responses).
type FileOpened struct {
	Envelope
	Size *int64 `json:"size,omitempty"`
}

// NewFileOpened builds a file.opened for the given rid/sid. size is a pointer
// so a "size unknown" call (Content-Length absent) can be represented with
// nil and dropped from the wire; a non-nil zero is a legitimate empty file.
func NewFileOpened(rid, sid uint32, size *int64) FileOpened {
	return FileOpened{
		Envelope: Envelope{Type: TypeFileOpened, Rid: rid, Sid: sid},
		Size:     size,
	}
}

// FileEof (agent -> Wisper) is the terminal frame of a successful file.read
// stream: the whole file's bytes have been sent on the sid.
type FileEof struct {
	Envelope
}

// NewFileEof builds a file.eof for the sid.
func NewFileEof(sid uint32) FileEof {
	return FileEof{Envelope: Envelope{Type: TypeFileEof, Sid: sid}}
}
