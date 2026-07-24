// Package manager is a tiny REST client for the Wisper manager's host API. The
// agent uses it to self-register a host (POST /v1/hosts) and receive the agent
// token that authenticates the tunnel handshake.
//
// It deliberately does NO logging: neither the API key used to authorize
// registration nor the agent token returned by it must ever reach a log line.
// Callers own error presentation; the errors returned here carry only the HTTP
// status and the manager's own error message, never the API key or token.
package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// defaultTimeout bounds a single manager REST call.
const defaultTimeout = 15 * time.Second

// Client performs REST calls against a Wisper manager.
type Client struct {
	http *http.Client
}

// NewClient constructs a manager REST client. If httpClient is nil a default
// client with a sane timeout is used.
func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{http: httpClient}
}

// RESTBase derives the manager's REST base URL (scheme://host[:port]) from a
// configured manager URL. The manager URL may be supplied either as an http(s)
// base or as the ws(s) .../agent tunnel URL, so ws is mapped to http and wss to
// https; any path, query, or fragment is dropped.
func RESTBase(managerURL string) (string, error) {
	raw := strings.TrimSpace(managerURL)
	if raw == "" {
		return "", fmt.Errorf("manager: manager URL is not configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("manager: parse manager URL: %w", err)
	}
	var scheme string
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		scheme = "http"
	case "https", "wss":
		scheme = "https"
	default:
		return "", fmt.Errorf("manager: unsupported manager URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("manager: manager URL has no host")
	}
	return scheme + "://" + u.Host, nil
}

// TunnelURL derives the manager's WebSocket tunnel URL (ws(s)://host[:port]/agent)
// from a configured manager URL. The manager URL may be supplied either as an
// http(s) base or as the ws(s) .../agent tunnel URL, so http is mapped to ws and
// https to wss; any supplied path is normalized to "/agent". It is the inverse of
// RESTBase so the same configured value drives both registration and the dial.
func TunnelURL(managerURL string) (string, error) {
	raw := strings.TrimSpace(managerURL)
	if raw == "" {
		return "", fmt.Errorf("manager: manager URL is not configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("manager: parse manager URL: %w", err)
	}
	var scheme string
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		scheme = "ws"
	case "https", "wss":
		scheme = "wss"
	default:
		return "", fmt.Errorf("manager: unsupported manager URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("manager: manager URL has no host")
	}
	return scheme + "://" + u.Host + "/agent", nil
}

// RegisterRequest is the POST /v1/hosts request body. Name and Label are
// optional descriptive fields; the API key travels in the Authorization header,
// never the body.
type RegisterRequest struct {
	Name  string `json:"name,omitempty"`
	Label string `json:"label,omitempty"`
}

// RegisterResult is the useful subset of the POST /v1/hosts response: the newly
// created host id and the agent token minted for it.
type RegisterResult struct {
	HostID     string
	AgentToken string
}

// RegisterHost self-registers a host with the manager: it POSTs to
// restBase + "/v1/hosts" with Authorization: Bearer <apiKey> and returns the
// created host id and agent token. The API key is never logged; a non-2xx
// response becomes an error carrying the status and manager message only.
func (c *Client) RegisterHost(ctx context.Context, restBase, apiKey string, req RegisterRequest) (RegisterResult, error) {
	if strings.TrimSpace(apiKey) == "" {
		return RegisterResult{}, fmt.Errorf("manager: API key is required")
	}

	body, err := json.Marshal(req)
	if err != nil {
		return RegisterResult{}, fmt.Errorf("manager: marshal request: %w", err)
	}

	endpoint := strings.TrimRight(restBase, "/") + "/v1/hosts"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return RegisterResult{}, fmt.Errorf("manager: build request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return RegisterResult{}, fmt.Errorf("manager: POST /v1/hosts: %w", err)
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if msg := errorMessage(data); msg != "" {
			return RegisterResult{}, fmt.Errorf("manager: register host: http %d: %s", resp.StatusCode, msg)
		}
		return RegisterResult{}, fmt.Errorf("manager: register host: http %d", resp.StatusCode)
	}

	// The manager may name the id field "id" or "host_id"; accept either.
	var parsed struct {
		AgentToken string `json:"agent_token"`
		ID         string `json:"id"`
		HostID     string `json:"host_id"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return RegisterResult{}, fmt.Errorf("manager: decode response: %w", err)
	}
	if parsed.AgentToken == "" {
		return RegisterResult{}, fmt.Errorf("manager: register host: response did not include an agent token")
	}
	hostID := parsed.ID
	if hostID == "" {
		hostID = parsed.HostID
	}
	return RegisterResult{HostID: hostID, AgentToken: parsed.AgentToken}, nil
}

// errorMessage extracts a manager {"error": "..."} message from a response body,
// returning "" when the body is empty or not that shape.
func errorMessage(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &e); err == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(data))
}
