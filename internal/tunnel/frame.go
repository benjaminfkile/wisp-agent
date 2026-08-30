// Package tunnel defines the wire types for the wisp-agent ⇄ Wisper tunnel.
//
// Control messages are JSON text frames carrying an Envelope header; stream data
// (PTY / exec bytes) are binary frames with a compact fixed header. See
// docs/TUNNEL.md (§2 framing, §5 control catalog) in the wisper-api repo.
package tunnel

import (
	"encoding/binary"
	"errors"
)

// ProtocolVersion is the tunnel protocol version advertised in the hello frame
// (docs/TUNNEL.md §4).
const ProtocolVersion = 1

// Control frame types (docs/TUNNEL.md §5).
const (
	TypeHello            = "hello"
	TypeHelloAck         = "hello.ack"
	TypeCapabilityUpdate = "capability.update"
	TypeHostHeartbeat    = "host.heartbeat"
	TypeError            = "error"

	TypeLeaseCreate   = "lease.create"
	TypeLeaseAccepted = "lease.accepted"
	TypeLeaseReady    = "lease.ready"
	TypeLeaseFailed   = "lease.failed"
	TypeLeaseRelease  = "lease.release"
	TypeLeaseReleased = "lease.released"
	TypeLeaseEnded    = "lease.ended"

	TypeExecRun    = "exec.run"
	TypeExecResult = "exec.result"
	TypeExecOpen   = "exec.open"
	TypeExecOpened = "exec.opened"
	TypeExecExit   = "exec.exit"

	TypeShellOpen   = "shell.open"
	TypeShellOpened = "shell.opened"
	TypeShellResize = "shell.resize"

	TypeFileRead   = "file.read"
	TypeFileOpened = "file.opened"
	TypeFileEof    = "file.eof"

	TypeStreamCredit = "stream.credit"
	TypeStreamClose  = "stream.close"
	TypeStreamClosed = "stream.closed"
)

// Envelope is the common header of every JSON control frame (docs/TUNNEL.md §2).
// Concrete message types embed it and add their own fields.
type Envelope struct {
	Type string `json:"t"`
	Rid  uint32 `json:"rid,omitempty"`
	Sid  uint32 `json:"sid,omitempty"`
}

// Binary data-frame layout (docs/TUNNEL.md §2): ver(1) channel(1) sid(4) payload.
const (
	binaryVersion = 1
	binHeaderLen  = 6
	// MaxPayload is the largest data payload per binary frame; larger output is
	// chunked into multiple frames.
	MaxPayload = 32 * 1024
)

// Channels carried in a binary frame's header (docs/TUNNEL.md §2, §6).
const (
	ChannelStdin  byte = 0 // client → PTY stdin
	ChannelStdout byte = 1 // stdout / PTY output
	ChannelStderr byte = 2 // exec stderr
)

// Frame-level errors.
var (
	ErrShortFrame   = errors.New("tunnel: binary frame shorter than header")
	ErrBadVersion   = errors.New("tunnel: unknown binary frame version")
	ErrPayloadLarge = errors.New("tunnel: payload exceeds MaxPayload")
)

// BinaryFrame is a decoded binary stream frame.
type BinaryFrame struct {
	Channel byte
	Sid     uint32
	Data    []byte
}

// Encode serializes the frame to its wire layout (header + payload).
func (f BinaryFrame) Encode() ([]byte, error) {
	if len(f.Data) > MaxPayload {
		return nil, ErrPayloadLarge
	}
	buf := make([]byte, binHeaderLen+len(f.Data))
	buf[0] = binaryVersion
	buf[1] = f.Channel
	binary.BigEndian.PutUint32(buf[2:binHeaderLen], f.Sid)
	copy(buf[binHeaderLen:], f.Data)
	return buf, nil
}

// DecodeBinaryFrame parses a wire binary frame. The returned Data aliases b; copy
// it if it must outlive the source buffer.
func DecodeBinaryFrame(b []byte) (BinaryFrame, error) {
	if len(b) < binHeaderLen {
		return BinaryFrame{}, ErrShortFrame
	}
	if b[0] != binaryVersion {
		return BinaryFrame{}, ErrBadVersion
	}
	return BinaryFrame{
		Channel: b[1],
		Sid:     binary.BigEndian.Uint32(b[2:binHeaderLen]),
		Data:    b[binHeaderLen:],
	}, nil
}
