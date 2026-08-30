// Package wisp is a small HTTP client for the local wisp broker's contract API.
// The agent bridge uses it to turn tunnel lease/exec frames into wisp contract
// lifecycle calls (docs/DESIGN.md §5).
//
// Two token scopes are in play: the wisp app token (config WispToken) authorizes
// contract creation and read, while each created contract returns its own
// per-contract token that authorizes exec and delete on that contract.
package wisp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Client talks to a single wisp broker base URL using an app token.
type Client struct {
	baseURL  string
	appToken string
	http     *http.Client
}

// NewClient constructs a wisp client. If httpClient is nil a default client is
// used; callers should prefer passing one with sane timeouts.
func NewClient(baseURL, appToken string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &Client{
		baseURL:  strings.TrimRight(baseURL, "/"),
		appToken: appToken,
		http:     httpClient,
	}
}

// Resources is the per-contract resource request. Field names mirror the wisp
// API (snake_case).
type Resources struct {
	CPUs     float64 `json:"cpus"`
	MemoryMB int     `json:"memory_mb"`
	Pids     int     `json:"pids"`
	// Gpus is the number of GPUs requested (default 0), forwarded verbatim from
	// the lease.create frame. wisp is the enforcer; the agent never interprets it.
	Gpus int `json:"gpus"`
}

// ContractFile is one entry in a CreateContractRequest.Files array: a file
// wisp writes into the container after start and before userdata runs, so the
// userdata script can read it. Path is absolute unix-style; ContentBase64 is
// the file's bytes (standard base64). The agent forwards each entry verbatim
// and applies no caps of its own; wisp is the enforcer (at most 16 files, 1
// MiB total decoded across all files, path shape / uniqueness / base64
// validation) and rejects on violation with validation_error.
type ContractFile struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
}

// CreateContractRequest is the POST /contracts body.
type CreateContractRequest struct {
	TTLSeconds int       `json:"ttl_seconds"`
	Image      string    `json:"image"`
	Network    string    `json:"network"`
	Resources  Resources `json:"resources"`
	Userdata   string    `json:"userdata"`
	// Isolation is an OPTIONAL isolation level forwarded to wisp verbatim. It is
	// omitted from the request body entirely when empty, in which case wisp
	// applies its own default (shared).
	Isolation string `json:"isolation,omitempty"`
	// Env is an OPTIONAL, opaque environment map forwarded to wisp verbatim.
	// It is omitted from the request body entirely when empty/nil.
	Env map[string]string `json:"env,omitempty"`
	// Files is an OPTIONAL array of files wisp writes into the container after
	// start and before userdata runs. Forwarded verbatim; wisp is the
	// enforcer of every cap. Omitted from the request body when empty/nil.
	Files []ContractFile `json:"files,omitempty"`
	// ExternalID is an OPTIONAL opaque caller-supplied id (the upstream lease id)
	// that wisp persists on the container so it can be re-adopted during startup
	// reconcile and returned in GET /contracts. The agent uses it as the key that
	// binds a live wisp contract back to a Wisper lease across agent restarts.
	// Omitted from the request body entirely when empty.
	ExternalID string `json:"external_id,omitempty"`
}

// CreateContractResponse is the 201 body from POST /contracts. Token is the
// per-contract token used for subsequent exec/delete calls. ExpiresAt is the
// wall-clock TTL deadline (Unix seconds); it is 0 when wisp omits the field,
// in which case the bridge falls back to now+ttl_seconds.
type CreateContractResponse struct {
	ContractID string `json:"contract_id"`
	Token      string `json:"token"`
	Status     string `json:"status"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

// ExecResponse is the body from POST /contracts/{id}/exec.
type ExecResponse struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

// GetContractResponse is the body from GET /contracts/{id}. TTLSecondsRemaining
// is a pointer so the caller can distinguish "wisp explicitly reported 0
// seconds left" (TTL reached) from "wisp omitted the field" (unknown), instead
// of decoding a missing field as 0 and ending every live lease on the next
// poll if wisp ever stops emitting it.
type GetContractResponse struct {
	ContractID          string `json:"contract_id"`
	Status              string `json:"status"`
	TTLSecondsRemaining *int   `json:"ttl_seconds_remaining,omitempty"`
}

// Contract is one entry in the GET /contracts response. Only non-terminal
// contracts are returned; ExternalID is the caller-supplied id the agent used
// on POST /contracts (empty string when the contract was created without one).
type Contract struct {
	ID                  string   `json:"id"`
	ExternalID          string   `json:"external_id"`
	Token               string   `json:"token"`
	Status              string   `json:"status"`
	ExpiresAt           int64    `json:"expires_at"`
	TTLSecondsRemaining int      `json:"ttl_seconds_remaining"`
	ReservedCPUs        float64  `json:"reserved_cpus"`
	ReservedMemoryMB    int      `json:"reserved_memory_mb"`
	Gpus                []string `json:"gpus"`
}

// ListContractsResponse is the 200 body from GET /contracts.
type ListContractsResponse struct {
	Contracts []Contract `json:"contracts"`
}

// APIError is returned for any non-2xx wisp response. It carries the HTTP status
// and, when present, the wisp {"error": ...} body message.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("wisp: http %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("wisp: http %d", e.StatusCode)
}

// CreateContract provisions a new contract using the app token. wisp provisions
// synchronously and returns 201 with the contract id, per-contract token, and
// status.
func (c *Client) CreateContract(ctx context.Context, req CreateContractRequest) (CreateContractResponse, error) {
	var out CreateContractResponse
	if err := c.do(ctx, http.MethodPost, "/contracts", c.appToken, req, &out); err != nil {
		return CreateContractResponse{}, err
	}
	return out, nil
}

// Exec runs a synchronous command in a contract using its per-contract token.
func (c *Client) Exec(ctx context.Context, contractID, contractToken string, command string) (ExecResponse, error) {
	var out ExecResponse
	body := struct {
		Command string `json:"command"`
	}{Command: command}
	path := "/contracts/" + contractID + "/exec"
	if err := c.do(ctx, http.MethodPost, path, contractToken, body, &out); err != nil {
		return ExecResponse{}, err
	}
	return out, nil
}

// DeleteContract tears a contract down using its per-contract token.
func (c *Client) DeleteContract(ctx context.Context, contractID, contractToken string) error {
	path := "/contracts/" + contractID
	return c.do(ctx, http.MethodDelete, path, contractToken, nil, nil)
}

// GetContract reads a contract's status and remaining TTL using the app token.
// It is used for TTL-expiry detection.
func (c *Client) GetContract(ctx context.Context, contractID string) (GetContractResponse, error) {
	var out GetContractResponse
	path := "/contracts/" + contractID
	if err := c.do(ctx, http.MethodGet, path, c.appToken, nil, &out); err != nil {
		return GetContractResponse{}, err
	}
	return out, nil
}

// ListContracts reads every non-terminal contract wisp currently holds, using
// the app token. The bridge uses it at session start to resync its lease map
// so a fresh agent process does not falsely report an empty live-lease set.
func (c *Client) ListContracts(ctx context.Context) ([]Contract, error) {
	var out ListContractsResponse
	if err := c.do(ctx, http.MethodGet, "/contracts", c.appToken, nil, &out); err != nil {
		return nil, err
	}
	return out.Contracts, nil
}

// do performs a single request: it marshals body (when non-nil), sets the bearer
// token, and decodes a 2xx JSON response into out (when non-nil). Any non-2xx
// status becomes an *APIError carrying the wisp error message when present.
func (c *Client) do(ctx context.Context, method, path, token string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("wisp: marshal request: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("wisp: build request: %w", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("wisp: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{StatusCode: resp.StatusCode, Message: errorMessage(data)}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("wisp: decode response: %w", err)
		}
	}
	return nil
}

// errorMessage extracts a wisp {"error": "..."} message from a response body,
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
