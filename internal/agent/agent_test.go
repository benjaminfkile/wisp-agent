package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

func testConfig() config.Config {
	return config.Config{
		ManagerURL:       "wss://manager/agent",
		HostToken:        "ht",
		WispURL:          config.DefaultWispURL,
		PingInterval:     time.Second,
		SupersedeBackoff: config.DefaultSupersedeBackoff,
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunStopsOnContextCancel(t *testing.T) {
	a := New(testConfig(), discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := a.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err = %v, want context.Canceled", err)
	}
}

// TestIsSupersedeClose covers the close-error classification that drives the
// supersede back-off: only a manager close whose reason names the supersede
// counts; ordinary drops and unrelated closes do not.
func TestIsSupersedeClose(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"normal-supersede-1000", &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "superseded by new connection"}, true},
		{"mixed-case", &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "Connection Superseded"}, true},
		{"misspelled-superceded", &websocket.CloseError{Code: websocket.ClosePolicyViolation, Text: "superceded"}, true},
		{"policy-violation-supersede", &websocket.CloseError{Code: websocket.ClosePolicyViolation, Text: "tunnel superseded"}, true},
		{"normal-close-other-reason", &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "shutting down"}, false},
		{"going-away", &websocket.CloseError{Code: websocket.CloseGoingAway, Text: "bye"}, false},
		{"plain-network-error", errors.New("read tcp: connection reset by peer"), false},
		{"nil", nil, false},
		{"wrapped-supersede", fmt.Errorf("read: %w", &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "superseded by new connection"}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSupersedeClose(tc.err); got != tc.want {
				t.Fatalf("isSupersedeClose(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestPlanReconnect verifies the supersede-vs-normal reconnect decision: normal
// drops keep the fast exponential backoff; a supersede close backs off by the
// configured supersede delay, or stops when that delay is non-positive.
func TestPlanReconnect(t *testing.T) {
	const normalBackoff = 500 * time.Millisecond
	const supersedeBackoff = 5 * time.Minute
	supersede := &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "superseded by new connection"}
	drop := errors.New("unexpected EOF")

	t.Run("normal-drop-stays-fast", func(t *testing.T) {
		base, stop, superseded := planReconnect(drop, supersedeBackoff, normalBackoff)
		if superseded || stop {
			t.Fatalf("normal drop: superseded=%v stop=%v, want both false", superseded, stop)
		}
		if base != normalBackoff {
			t.Fatalf("normal drop base = %s, want %s (fast schedule preserved)", base, normalBackoff)
		}
	})

	t.Run("supersede-backs-off", func(t *testing.T) {
		base, stop, superseded := planReconnect(supersede, supersedeBackoff, normalBackoff)
		if !superseded {
			t.Fatal("supersede close: superseded = false, want true")
		}
		if stop {
			t.Fatal("supersede close with positive backoff should not stop")
		}
		if base != supersedeBackoff {
			t.Fatalf("supersede base = %s, want the supersede backoff %s", base, supersedeBackoff)
		}
		if base <= normalBackoff {
			t.Fatalf("supersede base %s should be substantially larger than the normal backoff %s", base, normalBackoff)
		}
	})

	t.Run("supersede-stop-when-non-positive", func(t *testing.T) {
		for _, d := range []time.Duration{0, -time.Second} {
			base, stop, superseded := planReconnect(supersede, d, normalBackoff)
			if !superseded {
				t.Fatalf("backoff=%s: superseded = false, want true", d)
			}
			if !stop {
				t.Fatalf("backoff=%s: stop = false, want true (reconnect disabled)", d)
			}
			if base != 0 {
				t.Fatalf("backoff=%s: base = %s, want 0 when stopping", d, base)
			}
		}
	})
}

func TestNewRetainsConfig(t *testing.T) {
	cfg := testConfig()
	a := New(cfg, discardLogger())
	if a.cfg.ManagerURL != cfg.ManagerURL {
		t.Fatalf("agent did not retain config: %q", a.cfg.ManagerURL)
	}
}
