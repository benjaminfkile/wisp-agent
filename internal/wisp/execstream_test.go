package wisp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// sseExecHandler builds an httptest handler that serves a wisp streaming exec:
// it records the request, then writes the given raw SSE body (flushing so the
// client sees frames incrementally).
func sseExecHandler(rec *execRecorder, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		// Write frame-by-frame (split on the blank-line separator) with a flush so
		// the client parses incrementally, exercising the streaming path.
		for _, frame := range strings.SplitAfter(body, "\n\n") {
			if frame == "" {
				continue
			}
			_, _ = w.Write([]byte(frame))
			if fl != nil {
				fl.Flush()
			}
		}
	}
}

type execRecorder struct {
	mu     sync.Mutex
	path   string
	query  string
	auth   string
	body   string
	accept string
}

func (e *execRecorder) record(r *http.Request) {
	reqBody, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	e.path = r.URL.Path
	e.query = r.URL.RawQuery
	e.auth = r.Header.Get("Authorization")
	e.accept = r.Header.Get("Accept")
	e.body = string(reqBody)
	e.mu.Unlock()
}

func TestExecStreamParsesChunksAndExit(t *testing.T) {
	rec := &execRecorder{}
	body := "event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"hello \"}\n\n" +
		"event: chunk\ndata: {\"stream\":\"stderr\",\"data\":\"warn\"}\n\n" +
		"event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"world\"}\n\n" +
		"event: exit\ndata: {\"exit_code\":3}\n\n"
	srv := httptest.NewServer(sseExecHandler(rec, body))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())

	var chunks []ExecChunk
	exit, err := c.ExecStream(context.Background(), "c1", "ct1", "echo hi", func(ch ExecChunk) error {
		chunks = append(chunks, ExecChunk{Stream: ch.Stream, Data: append([]byte(nil), ch.Data...)})
		return nil
	})
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	if exit != 3 {
		t.Fatalf("exit = %d, want 3", exit)
	}

	// The request hit the streaming endpoint with the per-contract bearer token and
	// the command body.
	rec.mu.Lock()
	path, query, auth, accept, reqBody := rec.path, rec.query, rec.auth, rec.accept, rec.body
	rec.mu.Unlock()
	if path != "/contracts/c1/exec" || query != "stream=1" {
		t.Fatalf("request = %s?%s, want /contracts/c1/exec?stream=1", path, query)
	}
	if auth != "Bearer ct1" {
		t.Fatalf("auth = %q, want Bearer ct1", auth)
	}
	if accept != "text/event-stream" {
		t.Fatalf("Accept = %q, want text/event-stream", accept)
	}
	if !strings.Contains(reqBody, `"command":"echo hi"`) {
		t.Fatalf("body = %q, want command", reqBody)
	}

	if len(chunks) != 3 {
		t.Fatalf("got %d chunks, want 3: %+v", len(chunks), chunks)
	}
	if chunks[0].Stream != "stdout" || string(chunks[0].Data) != "hello " {
		t.Fatalf("chunk[0] = %+v", chunks[0])
	}
	if chunks[1].Stream != "stderr" || string(chunks[1].Data) != "warn" {
		t.Fatalf("chunk[1] = %+v", chunks[1])
	}
	if chunks[2].Stream != "stdout" || string(chunks[2].Data) != "world" {
		t.Fatalf("chunk[2] = %+v", chunks[2])
	}
}

func TestExecStreamErrorEvent(t *testing.T) {
	rec := &execRecorder{}
	body := "event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"partial\"}\n\n" +
		"event: error\ndata: {\"error\":\"boom\"}\n\n"
	srv := httptest.NewServer(sseExecHandler(rec, body))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.ExecStream(context.Background(), "c1", "ct1", "x", func(ExecChunk) error { return nil })
	var se *ExecStreamError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *ExecStreamError", err)
	}
	if se.Message != "boom" {
		t.Fatalf("error message = %q, want boom", se.Message)
	}
}

func TestExecStreamNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"nope"}`, http.StatusForbidden)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.ExecStream(context.Background(), "c1", "ct1", "x", func(ExecChunk) error { return nil })
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusForbidden {
		t.Fatalf("err = %v, want APIError 403", err)
	}
}

func TestExecStreamContextCancel(t *testing.T) {
	// The server sends one chunk then blocks; cancelling the ctx must abort the
	// read and return promptly.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("event: chunk\ndata: {\"stream\":\"stdout\",\"data\":\"x\"}\n\n"))
		if fl != nil {
			fl.Flush()
		}
		<-release // hold the response open until the test releases it
	}))
	defer srv.Close()
	defer close(release)

	c := NewClient(srv.URL, "app-token", srv.Client())
	ctx, cancel := context.WithCancel(context.Background())

	gotChunk := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := c.ExecStream(ctx, "c1", "ct1", "x", func(ExecChunk) error {
			select {
			case gotChunk <- struct{}{}:
			default:
			}
			return nil
		})
		done <- err
	}()

	select {
	case <-gotChunk:
	case <-time.After(2 * time.Second):
		t.Fatal("never received first chunk")
	}

	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ExecStream returned nil after cancel, want error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ExecStream did not return after ctx cancel")
	}
}
