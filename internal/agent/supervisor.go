package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/benjaminfkile/wisp-agent/internal/tunnel"
)

// Status is the coarse connection state reported by a Supervisor.
type Status string

const (
	// StatusDisconnected means the tunnel is stopped: either never started, or
	// Stopped, or the runner exited cleanly. The process stays alive.
	StatusDisconnected Status = "disconnected"
	// StatusConnecting means a dial/handshake is in progress (including the
	// reconnect backoff between attempts).
	StatusConnecting Status = "connecting"
	// StatusOnline means the tunnel handshake succeeded and a session is live.
	StatusOnline Status = "online"
	// StatusError means the runner exited with an error while started, or the
	// last session ended with an error and a reconnect is pending.
	StatusError Status = "error"
)

// State is an immutable snapshot of a Supervisor's connection state.
type State struct {
	Status    Status    `json:"status"`
	LastError string    `json:"lastError,omitempty"`
	SessionID string    `json:"sessionId,omitempty"`
	Since     time.Time `json:"since"`
}

// Hooks lets a runner report connection-lifecycle transitions back to the
// Supervisor. All three are always non-nil when a Supervisor invokes a runner.
type Hooks struct {
	// Connecting is called before each dial attempt.
	Connecting func()
	// Online is called with the session id on each accepted handshake.
	Online func(sessionID string)
	// Offline is called when a session ends or a dial fails (never for a clean
	// context cancellation).
	Offline func(err error)
}

// Supervisor owns an Agent's tunnel lifecycle. It can Start (begin
// connecting/reconnecting) and Stop (disconnect and stop reconnecting) at
// runtime while the process stays alive, and reports the current State.
//
// Start/Stop drive the underlying Agent.Run under a child context: Stop cancels
// it, Start creates a fresh one. The Agent's reconnect/backoff-on-drop behavior
// is preserved unchanged while started.
type Supervisor struct {
	logger *slog.Logger
	// run performs one full "run until ctx canceled or fatal" over the tunnel,
	// reporting transitions through the given Hooks. It is the injection point for
	// tests (stubbed dial/run) and wraps Agent.Run in production.
	run func(ctx context.Context, h Hooks) error

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
	state   State
}

// NewSupervisor builds a Supervisor that drives the given Agent.
func NewSupervisor(a *Agent, logger *slog.Logger) *Supervisor {
	run := func(ctx context.Context, h Hooks) error {
		a.onConnecting = h.Connecting
		a.onSession = func(ack tunnel.HelloAck) { h.Online(ack.SessionID) }
		a.onDisconnect = h.Offline
		return a.Run(ctx)
	}
	return newSupervisor(run, logger)
}

// newSupervisor is the internal constructor used by NewSupervisor and by tests
// that inject a stubbed runner.
func newSupervisor(run func(context.Context, Hooks) error, logger *slog.Logger) *Supervisor {
	return &Supervisor{
		logger: logger,
		run:    run,
		state:  State{Status: StatusDisconnected, Since: time.Now()},
	}
}

// Start begins connecting (and reconnecting) the tunnel. It is idempotent: a
// second call while already started is a no-op.
func (s *Supervisor) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.started = true
	s.cancel = cancel
	s.done = done
	s.state = State{Status: StatusConnecting, Since: time.Now()}
	s.mu.Unlock()

	if s.logger != nil {
		s.logger.Info("supervisor starting tunnel")
	}

	hooks := Hooks{
		Connecting: s.markConnecting,
		Online:     s.markOnline,
		Offline:    s.markOffline,
	}
	go func() {
		defer close(done)
		err := s.run(ctx, hooks)
		s.finish(err)
	}()
}

// Stop disconnects the tunnel and stops reconnecting. The process keeps running.
// It blocks until the underlying runner has exited, and is idempotent.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()

	if s.logger != nil {
		s.logger.Info("supervisor stopping tunnel")
	}

	cancel()
	<-done // finish() runs before done closes, settling the final state.
}

// State returns a snapshot of the current connection state.
func (s *Supervisor) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// finish settles the state after the runner returns, whether from a Stop
// (context canceled → disconnected) or a self-exit (error → error).
func (s *Supervisor) finish(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = false
	s.cancel = nil
	s.done = nil
	if err == nil || errors.Is(err, context.Canceled) {
		s.state = State{Status: StatusDisconnected, Since: time.Now()}
		return
	}
	s.state = State{Status: StatusError, LastError: err.Error(), Since: time.Now()}
}

func (s *Supervisor) markConnecting() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserve LastError so a reconnect-in-progress still surfaces why the last
	// session dropped; a successful handshake clears it.
	s.state = State{Status: StatusConnecting, LastError: s.state.LastError, Since: time.Now()}
}

func (s *Supervisor) markOnline(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = State{Status: StatusOnline, SessionID: sessionID, Since: time.Now()}
}

func (s *Supervisor) markOffline(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.state = State{Status: StatusError, LastError: msg, Since: time.Now()}
}
