package tunnel

import (
	"bytes"
	"errors"
	"testing"
)

func TestBinaryFrameRoundTrip(t *testing.T) {
	in := BinaryFrame{Channel: ChannelStdout, Sid: 0xDEADBEEF, Data: []byte("hello pty")}

	b, err := in.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if len(b) != binHeaderLen+len(in.Data) {
		t.Fatalf("encoded length = %d, want %d", len(b), binHeaderLen+len(in.Data))
	}

	out, err := DecodeBinaryFrame(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if out.Channel != in.Channel || out.Sid != in.Sid || !bytes.Equal(out.Data, in.Data) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
	}
}

func TestDecodeShortFrame(t *testing.T) {
	if _, err := DecodeBinaryFrame([]byte{1, 2, 3}); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("err = %v, want ErrShortFrame", err)
	}
}

func TestDecodeBadVersion(t *testing.T) {
	b := []byte{9, ChannelStdout, 0, 0, 0, 1}
	if _, err := DecodeBinaryFrame(b); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("err = %v, want ErrBadVersion", err)
	}
}

func TestEncodePayloadTooLarge(t *testing.T) {
	f := BinaryFrame{Channel: ChannelStdout, Data: make([]byte, MaxPayload+1)}
	if _, err := f.Encode(); !errors.Is(err, ErrPayloadLarge) {
		t.Fatalf("err = %v, want ErrPayloadLarge", err)
	}
}

func TestEncodeMaxPayloadOK(t *testing.T) {
	f := BinaryFrame{Channel: ChannelStdout, Sid: 1, Data: make([]byte, MaxPayload)}
	if _, err := f.Encode(); err != nil {
		t.Fatalf("Encode at MaxPayload should succeed: %v", err)
	}
}
