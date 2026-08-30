package wisp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// FileReadResponse is a live GET /contracts/{id}/files?path= body. The caller
// MUST Close Body after draining it. Size is the response's Content-Length
// when wisp sent one; SizeKnown reports whether Size is authoritative (a
// chunked or unknown-length response leaves it false, and the manager
// receives no size hint). ContentType is captured for context but the agent
// treats the body as opaque bytes.
type FileReadResponse struct {
	Body        io.ReadCloser
	Size        int64
	SizeKnown   bool
	ContentType string
}

// GetFile streams a single file from a live lease's container back to the
// caller. It calls GET /contracts/{id}/files?path=<Path>, preferring the
// per-contract token when supplied and falling back to the app token when
// contractToken is empty (same auth rule as per-contract GET). Non-2xx
// responses close the body and return an *APIError; a successful call hands
// the body back OPEN so the caller can stream it without buffering the whole
// file in memory.
func (c *Client) GetFile(ctx context.Context, contractID, contractToken, path string) (*FileReadResponse, error) {
	q := url.Values{}
	q.Set("path", path)
	reqURL := c.baseURL + "/contracts/" + contractID + "/files?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("wisp: build file read request: %w", err)
	}
	token := contractToken
	if token == "" {
		token = c.appToken
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("wisp: GET file: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return nil, &APIError{StatusCode: resp.StatusCode, Message: errorMessage(data)}
	}

	out := &FileReadResponse{
		Body:        resp.Body,
		ContentType: resp.Header.Get("Content-Type"),
	}
	if resp.ContentLength >= 0 {
		out.Size = resp.ContentLength
		out.SizeKnown = true
	}
	return out, nil
}
