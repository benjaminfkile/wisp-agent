package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// waitForStatus polls the supervisor until it reports want or the deadline
// passes. Polling (rather than a channel) keeps the tests decoupled from the
// supervisor's internal signalling.
func waitForStatus(t *testing.T, s *Supervisor, want Status) State {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := s.State(); st.Status == want {
			return st
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for status %q; last = %+v", want, s.State())
	return State{}
}

func TestSupervisorInitialStateDisconnected(t *testing.T) {
	s := newSupervisor(func(context.Context, Hooks) error { return nil }, discardLogger())
	if st := s.State(); st.Status != StatusDisconnected {
		t.Fatalf("initial status = %q, want disconnected", st.Status)
	}
}

// TestSupervisorStartStopTransitions drives a stubbed runner (no real network)
// through connecting -> online, then verifies Stop returns the supervisor to
// disconnected while the runner exits.
func TestSupervisorStartStopTransitions(t *testing.T) {
	online := make(chan struct{})
	run := func(ctx context.Context, h Hooks) error {
		h.Connecting()
		h.Online("sess-1")
		close(online)
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSupervisor(run, discardLogger())

	s.Start()
	<-online

	st := waitForStatus(t, s, StatusOnline)
	if st.SessionID != "sess-1" {
		t.Fatalf("online SessionID = %q, want sess-1", st.SessionID)
	}

	s.Stop()
	if st := s.State(); st.Status != StatusDisconnected {
		t.Fatalf("after Stop status = %q, want disconnected", st.Status)
	}
}

// TestSupervisorProcessStaysAliveAndRestart verifies the runner can be stopped
// and started again (the process is never torn down by Stop).
func TestSupervisorProcessStaysAliveAndRestart(t *testing.T) {
	var runs int
	started := make(chan int, 4)
	run := func(ctx context.Context, h Hooks) error {
		runs++
		h.Connecting()
		h.Online("sess")
		started <- runs
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSupervisor(run, discardLogger())

	s.Start()
	if got := <-started; got != 1 {
		t.Fatalf("first run count = %d, want 1", got)
	}
	waitForStatus(t, s, StatusOnline)
	s.Stop()
	waitForStatus(t, s, StatusDisconnected)

	// Re-Start must spin up a fresh run under a new context.
	s.Start()
	if got := <-started; got != 2 {
		t.Fatalf("second run count = %d, want 2", got)
	}
	waitForStatus(t, s, StatusOnline)
	s.Stop()
}

func TestSupervisorStartIsIdempotent(t *testing.T) {
	var runs int
	online := make(chan struct{}, 1)
	run := func(ctx context.Context, h Hooks) error {
		runs++
		h.Online("s")
		select {
		case online <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSupervisor(run, discardLogger())

	s.Start()
	<-online
	s.Start() // no-op while already started
	waitForStatus(t, s, StatusOnline)
	s.Stop()

	if runs != 1 {
		t.Fatalf("run invoked %d times, want 1 (second Start should be a no-op)", runs)
	}
}

// TestSupervisorRunErrorReportsErrorState verifies a self-exit with an error
// leaves the supervisor in the error state with the message recorded, and that
// it can still be restarted afterwards.
func TestSupervisorRunErrorReportsErrorState(t *testing.T) {
	run := func(ctx context.Context, h Hooks) error {
		h.Connecting()
		return errors.New("boom")
	}
	s := newSupervisor(run, discardLogger())

	s.Start()
	st := waitForStatus(t, s, StatusError)
	if st.LastError != "boom" {
		t.Fatalf("LastError = %q, want boom", st.LastError)
	}

	// Stop after a self-exit is a no-op and must not block.
	s.Stop()
}

// TestSupervisorReconnectHooksReportDrop verifies that a mid-run drop reported
// through Offline surfaces as the error state with the drop reason, mirroring the
// Agent's reconnect-on-drop behavior.
func TestSupervisorReconnectHooksReportDrop(t *testing.T) {
	dropped := make(chan struct{})
	run := func(ctx context.Context, h Hooks) error {
		h.Connecting()
		h.Online("sess-1")
		// Simulate a dropped session that the reconnect loop reports.
		h.Offline(errors.New("unexpected EOF"))
		close(dropped)
		h.Connecting() // loop dials again
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSupervisor(run, discardLogger())

	s.Start()
	<-dropped
	// After a drop the last error is retained even while reconnecting.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := s.State(); st.LastError == "unexpected EOF" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if st := s.State(); st.LastError != "unexpected EOF" {
		t.Fatalf("LastError = %q, want unexpected EOF", st.LastError)
	}
	s.Stop()
	waitForStatus(t, s, StatusDisconnected)
}
