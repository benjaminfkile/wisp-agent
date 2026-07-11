package wisp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ExecChunk is one live output chunk from a streaming exec: a stream name
// ("stdout" or "stderr") and its bytes.
type ExecChunk struct {
	Stream string
	Data   []byte
}

// ExecStreamError is returned when the wisp SSE stream emits a terminal
// `error` event (as opposed to a transport failure or a clean exit).
type ExecStreamError struct {
	Message string
}

func (e *ExecStreamError) Error() string {
	if e.Message == "" {
		return "wisp: exec stream error"
	}
	return "wisp: exec stream error: " + e.Message
}

// ExecStream runs a command in a contract in STREAMING mode: it POSTs
// {WispURL}/contracts/{id}/exec?stream=1 with the per-contract bearer token and a
// {"command": "..."} body, then parses the wisp Server-Sent Events response,
// invoking onChunk for each `chunk` event as it arrives. It returns the command's
// exit code on the terminal `exit` event. A wisp `error` event, a non-2xx status,
// a transport failure, or ctx cancellation yields a non-nil error (and a zero exit
// code). onChunk may return an error to abort the stream early; that error is
// returned to the caller.
func (c *Client) ExecStream(ctx context.Context, contractID, contractToken, command string, onChunk func(ExecChunk) error) (int, error) {
	body, err := json.Marshal(struct {
		Command string `json:"command"`
	}{Command: command})
	if err != nil {
		return 0, fmt.Errorf("wisp: marshal exec stream request: %w", err)
	}

	url := c.baseURL + "/contracts/" + contractID + "/exec?stream=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("wisp: build exec stream request: %w", err)
	}
	if contractToken != "" {
		req.Header.Set("Authorization", "Bearer "+contractToken)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("wisp: POST exec stream: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(resp.Body)
		return 0, &APIError{StatusCode: resp.StatusCode, Message: errorMessage(data)}
	}

	return parseExecSSE(resp.Body, onChunk)
}

// parseExecSSE reads a wisp exec SSE stream: frames are separated by blank lines
// and carry `event:` and `data:` fields (data JSON-decoded per event). It returns
// the exit code from the terminal `exit` event, or an error for an `error` event,
// an onChunk abort, a read failure (e.g. ctx cancellation), or a stream that ends
// without an exit.
func parseExecSSE(r io.Reader, onChunk func(ExecChunk) error) (int, error) {
	sc := bufio.NewScanner(r)
	// Chunks can carry sizeable command output on one data line; allow large lines.
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var event string
	var dataLines []string

	dispatch := func() (int, bool, error) {
		if event == "" && len(dataLines) == 0 {
			return 0, false, nil
		}
		exit, done, err := dispatchExecEvent(event, strings.Join(dataLines, "\n"), onChunk)
		event = ""
		dataLines = dataLines[:0]
		return exit, done, err
	}

	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			exit, done, err := dispatch()
			if err != nil {
				return 0, err
			}
			if done {
				return exit, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // SSE comment
		}
		field, value := splitSSEField(line)
		switch field {
		case "event":
			event = value
		case "data":
			dataLines = append(dataLines, value)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("wisp: read exec stream: %w", err)
	}

	// A trailing frame not terminated by a blank line before EOF.
	exit, done, err := dispatch()
	if err != nil {
		return 0, err
	}
	if done {
		return exit, nil
	}
	return 0, io.ErrUnexpectedEOF
}

// dispatchExecEvent decodes one SSE frame. It returns (exitCode, true, nil) for a
// terminal exit, an error for an `error` event or a decode/onChunk failure, and
// (0, false, nil) for a chunk or an unknown event.
func dispatchExecEvent(event, data string, onChunk func(ExecChunk) error) (int, bool, error) {
	switch event {
	case "chunk":
		var c struct {
			Stream string `json:"stream"`
			Data   string `json:"data"`
		}
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return 0, false, fmt.Errorf("wisp: decode exec chunk: %w", err)
		}
		if onChunk != nil {
			if err := onChunk(ExecChunk{Stream: c.Stream, Data: []byte(c.Data)}); err != nil {
				return 0, false, err
			}
		}
		return 0, false, nil
	case "exit":
		var e struct {
			ExitCode int `json:"exit_code"`
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return 0, false, fmt.Errorf("wisp: decode exec exit: %w", err)
		}
		return e.ExitCode, true, nil
	case "error":
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal([]byte(data), &e)
		return 0, false, &ExecStreamError{Message: e.Error}
	default:
		return 0, false, nil // ignore unknown events
	}
}

// splitSSEField splits an SSE line into its field name and value, stripping a
// single optional space after the colon (per the SSE spec). A line with no colon
// is a field name with an empty value.
func splitSSEField(line string) (string, string) {
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimPrefix(line[i+1:], " ")
}
