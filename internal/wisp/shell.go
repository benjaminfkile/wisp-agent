package wisp

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Shell WebSocket tuning.
const (
	// shellDialTimeout bounds the wisp shell WebSocket upgrade.
	shellDialTimeout = 15 * time.Second
	// shellWriteWait bounds a single write to the wisp shell WebSocket.
	shellWriteWait = 10 * time.Second
)

// ShellConn wraps a dialed wisp shell WebSocket. wisp carries PTY bytes as
// binary messages in both directions; ShellConn exposes read/write helpers for
// them and serializes writes (gorilla forbids concurrent writers).
type ShellConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex
}

// DialShell opens the wisp broker's interactive-shell WebSocket for a contract.
// wisp authenticates the shell via a ?token= query param (the per-contract
// token), not an Authorization header, so the token is placed on the URL. The
// broker base URL's http/https scheme is mapped to ws/wss.
func (c *Client) DialShell(ctx context.Context, contractID, contractToken string) (*ShellConn, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, fmt.Errorf("wisp: parse base URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/contracts/" + contractID + "/shell"
	q := u.Query()
	q.Set("token", contractToken)
	u.RawQuery = q.Encode()

	dialer := websocket.Dialer{HandshakeTimeout: shellDialTimeout}
	ws, resp, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("wisp: dial shell: %w (status %d)", err, resp.StatusCode)
		}
		return nil, fmt.Errorf("wisp: dial shell: %w", err)
	}
	return &ShellConn{ws: ws}, nil
}

// ReadBinary returns the next binary message's payload. Non-binary control frames
// (e.g. text) from wisp are skipped. It returns the read error when the shell
// closes.
func (s *ShellConn) ReadBinary() ([]byte, error) {
	for {
		mt, data, err := s.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		if mt == websocket.BinaryMessage {
			return data, nil
		}
		// Ignore any text/keepalive frames wisp may interleave.
	}
}

// WriteBinary sends a payload as a single binary message.
func (s *ShellConn) WriteBinary(data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.ws.SetWriteDeadline(time.Now().Add(shellWriteWait)); err != nil {
		return err
	}
	return s.ws.WriteMessage(websocket.BinaryMessage, data)
}

// Close issues a best-effort normal close and tears the connection down.
func (s *ShellConn) Close() error {
	s.writeMu.Lock()
	msg := websocket.FormatCloseMessage(websocket.CloseNormalClosure, "")
	_ = s.ws.WriteControl(websocket.CloseMessage, msg, time.Now().Add(shellWriteWait))
	s.writeMu.Unlock()
	return s.ws.Close()
}
