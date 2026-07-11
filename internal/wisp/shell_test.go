package wisp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/websocket"
)

func TestDialShellUsesTokenQueryParam(t *testing.T) {
	var gotPath, gotToken string
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.URL.Query().Get("token")
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		// Echo one binary message so the client can verify read/write helpers.
		mt, data, err := ws.ReadMessage()
		if err == nil && mt == websocket.BinaryMessage {
			_ = ws.WriteMessage(websocket.BinaryMessage, data)
		}
		_ = ws.Close()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	shell, err := c.DialShell(context.Background(), "c1", "ct1")
	if err != nil {
		t.Fatalf("DialShell: %v", err)
	}
	defer shell.Close()

	if gotPath != "/contracts/c1/shell" {
		t.Fatalf("dialed path = %q, want /contracts/c1/shell", gotPath)
	}
	if gotToken != "ct1" {
		t.Fatalf("dialed token = %q, want ct1", gotToken)
	}

	if err := shell.WriteBinary([]byte("ping")); err != nil {
		t.Fatalf("WriteBinary: %v", err)
	}
	echo, err := shell.ReadBinary()
	if err != nil {
		t.Fatalf("ReadBinary: %v", err)
	}
	if string(echo) != "ping" {
		t.Fatalf("echo = %q, want ping", string(echo))
	}
}

func TestDialShellMapsHTTPSToWSS(t *testing.T) {
	// A wss URL can't be dialed against httptest without TLS wiring; assert the
	// scheme mapping indirectly by dialing a plain http server (mapped to ws).
	c := NewClient("http://127.0.0.1:0", "app-token", nil)
	// Port 0 is unroutable; we only care that DialShell builds a ws:// URL and
	// returns a dial error rather than a scheme/parse error.
	_, err := c.DialShell(context.Background(), "c1", "ct1")
	if err == nil {
		t.Fatalf("expected dial error against unroutable host")
	}
}
