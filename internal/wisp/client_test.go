package wisp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCreateContractUsesAppToken(t *testing.T) {
	var gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/contracts" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.CreateContract(context.Background(), CreateContractRequest{
		TTLSeconds: 3600,
		Image:      "ubuntu:24.04",
		Network:    "none",
		Resources:  Resources{CPUs: 1.5, MemoryMB: 2048, Pids: 512},
		Userdata:   "u",
	})
	if err != nil {
		t.Fatalf("CreateContract: %v", err)
	}
	if resp.ContractID != "c1" || resp.Token != "ct1" || resp.Status != "ready" {
		t.Fatalf("response = %+v", resp)
	}
	if gotAuth != "Bearer app-token" {
		t.Fatalf("Authorization = %q, want Bearer app-token", gotAuth)
	}
	for _, k := range []string{`"ttl_seconds":3600`, `"memory_mb":2048`, `"cpus":1.5`, `"pids":512`, `"image":"ubuntu:24.04"`} {
		if !contains(gotBody, k) {
			t.Errorf("request body missing %s\n got: %s", k, gotBody)
		}
	}
}

// TestCreateContractExpiresAt is the task #192 anchor: the create response
// carries expires_at (Unix seconds) so the bridge can decide "expired" vs
// "lost" from data it already owns rather than fabricating the wall-clock TTL
// deadline. An absent field decodes as 0 so the bridge can fall back to
// now+ttl_seconds without ambiguity.
func TestCreateContractExpiresAt(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int64
	}{
		{name: "present", body: `{"contract_id":"c1","token":"ct1","status":"ready","expires_at":1234567}`, want: 1234567},
		{name: "absent", body: `{"contract_id":"c1","token":"ct1","status":"ready"}`, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			resp, err := c.CreateContract(context.Background(), CreateContractRequest{Image: "u"})
			if err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if resp.ExpiresAt != tc.want {
				t.Fatalf("ExpiresAt = %d, want %d", resp.ExpiresAt, tc.want)
			}
		})
	}
}

func TestCreateContractEnv(t *testing.T) {
	// env present → included in the POST body; absent → omitted entirely.
	cases := []struct {
		name    string
		env     map[string]string
		wantKey string // substring that must appear, "" means env must be absent
		absent  bool
	}{
		{name: "present", env: map[string]string{"FOO": "bar"}, wantKey: `"env":{"FOO":"bar"}`},
		{name: "nil", env: nil, absent: true},
		{name: "empty", env: map[string]string{}, absent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			if _, err := c.CreateContract(context.Background(), CreateContractRequest{
				Image: "ubuntu:24.04",
				Env:   tc.env,
			}); err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if tc.absent {
				if contains(gotBody, `"env"`) {
					t.Fatalf("env should be omitted\n got: %s", gotBody)
				}
				return
			}
			if !contains(gotBody, tc.wantKey) {
				t.Fatalf("body missing %s\n got: %s", tc.wantKey, gotBody)
			}
		})
	}
}

func TestExecUsesContractToken(t *testing.T) {
	var gotAuth, gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte(`{"stdout":"hi\n","stderr":"","exit_code":0}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.Exec(context.Background(), "c1", "ct1", "echo hi")
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if resp.Stdout != "hi\n" || resp.ExitCode != 0 {
		t.Fatalf("response = %+v", resp)
	}
	if gotAuth != "Bearer ct1" {
		t.Fatalf("Authorization = %q, want Bearer ct1 (per-contract token)", gotAuth)
	}
	if gotPath != "/contracts/c1/exec" {
		t.Fatalf("path = %q", gotPath)
	}
	if !contains(gotBody, `"command":"echo hi"`) {
		t.Fatalf("body = %q", gotBody)
	}
}

func TestDeleteContract(t *testing.T) {
	var gotMethod, gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	if err := c.DeleteContract(context.Background(), "c1", "ct1"); err != nil {
		t.Fatalf("DeleteContract: %v", err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/contracts/c1" || gotAuth != "Bearer ct1" {
		t.Fatalf("method=%q path=%q auth=%q", gotMethod, gotPath, gotAuth)
	}
}

func TestGetContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/contracts/c1" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		ttl := 42
		_ = json.NewEncoder(w).Encode(GetContractResponse{ContractID: "c1", Status: "ready", TTLSecondsRemaining: &ttl})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetContract(context.Background(), "c1")
	if err != nil {
		t.Fatalf("GetContract: %v", err)
	}
	if resp.Status != "ready" || resp.TTLSecondsRemaining == nil || *resp.TTLSecondsRemaining != 42 {
		t.Fatalf("response = %+v", resp)
	}
}

// TestGetContractAbsentTTLDecodesAsNil is the anchor for task #179: when wisp
// omits ttl_seconds_remaining from the response body, the client must decode
// TTLSecondsRemaining as nil (field absent) rather than 0, so the bridge can
// distinguish "TTL unknown" from "TTL exhausted" instead of falsely ending
// every live lease on the next poll if wisp ever stops emitting the field.
func TestGetContractAbsentTTLDecodesAsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"contract_id":"c1","status":"running"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetContract(context.Background(), "c1")
	if err != nil {
		t.Fatalf("GetContract: %v", err)
	}
	if resp.TTLSecondsRemaining != nil {
		t.Fatalf("TTLSecondsRemaining = %v, want nil (absent field must decode as nil)", *resp.TTLSecondsRemaining)
	}
}

func TestNon2xxReturnsAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"no capacity"}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.CreateContract(context.Background(), CreateContractRequest{})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *APIError, got %v", err)
	}
	if apiErr.StatusCode != http.StatusInternalServerError || apiErr.Message != "no capacity" {
		t.Fatalf("apiErr = %+v", apiErr)
	}
}

func TestCreateContractIsolation(t *testing.T) {
	// isolation present → included in the POST body; absent → omitted entirely
	// so wisp applies its own default (shared).
	cases := []struct {
		name      string
		isolation string
		wantKey   string // substring that must appear, "" means isolation must be absent
		absent    bool
	}{
		{name: "present", isolation: "vm", wantKey: `"isolation":"vm"`},
		{name: "absent", isolation: "", absent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			_, err := c.CreateContract(context.Background(), CreateContractRequest{
				Image:     "ubuntu:24.04",
				Isolation: tc.isolation,
			})
			if err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if tc.absent {
				if contains(gotBody, `"isolation"`) {
					t.Fatalf("isolation should be omitted when empty\n got: %s", gotBody)
				}
				return
			}
			if !contains(gotBody, tc.wantKey) {
				t.Fatalf("request body missing %s\n got: %s", tc.wantKey, gotBody)
			}
		})
	}
}

func TestCreateContractForwardsGpus(t *testing.T) {
	// gpus is forwarded verbatim into resources; the neighbors carry no
	// omitempty, so a zero (omitted upstream) still reaches wisp as gpus:0.
	cases := []struct {
		name string
		gpus int
		want string
	}{
		{name: "requested", gpus: 2, want: `"gpus":2`},
		{name: "zero", gpus: 0, want: `"gpus":0`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			if _, err := c.CreateContract(context.Background(), CreateContractRequest{
				Image:     "ubuntu:24.04",
				Resources: Resources{Gpus: tc.gpus},
			}); err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if !contains(gotBody, tc.want) {
				t.Fatalf("request body missing %s\n got: %s", tc.want, gotBody)
			}
		})
	}
}

func TestCreateContractExternalID(t *testing.T) {
	// external_id present → included in the POST body; empty → omitted entirely
	// so the wire stays byte-compatible with older wisp deployments.
	cases := []struct {
		name       string
		externalID string
		wantKey    string
		absent     bool
	}{
		{name: "present", externalID: "lease-abc", wantKey: `"external_id":"lease-abc"`},
		{name: "absent", externalID: "", absent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			if _, err := c.CreateContract(context.Background(), CreateContractRequest{
				Image:      "ubuntu:24.04",
				ExternalID: tc.externalID,
			}); err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if tc.absent {
				if contains(gotBody, `"external_id"`) {
					t.Fatalf("external_id should be omitted when empty\n got: %s", gotBody)
				}
				return
			}
			if !contains(gotBody, tc.wantKey) {
				t.Fatalf("request body missing %s\n got: %s", tc.wantKey, gotBody)
			}
		})
	}
}

func TestListContractsUsesAppToken(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"contracts":[
			{"id":"c1","external_id":"lease-1","token":"ct1","status":"ready","expires_at":100,"ttl_seconds_remaining":42,"reserved_cpus":1.5,"reserved_memory_mb":2048,"gpus":["g0"]},
			{"id":"c2","external_id":"","token":"ct2","status":"provisioning","expires_at":200,"ttl_seconds_remaining":300,"reserved_cpus":0,"reserved_memory_mb":0}
		]}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	contracts, err := c.ListContracts(context.Background())
	if err != nil {
		t.Fatalf("ListContracts: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/contracts" || gotAuth != "Bearer app-token" {
		t.Fatalf("method=%q path=%q auth=%q", gotMethod, gotPath, gotAuth)
	}
	if len(contracts) != 2 {
		t.Fatalf("contracts length = %d, want 2", len(contracts))
	}
	c1 := contracts[0]
	if c1.ID != "c1" || c1.ExternalID != "lease-1" || c1.Token != "ct1" || c1.Status != "ready" {
		t.Fatalf("contracts[0] = %+v", c1)
	}
	if c1.TTLSecondsRemaining != 42 || c1.ExpiresAt != 100 || c1.ReservedCPUs != 1.5 || c1.ReservedMemoryMB != 2048 {
		t.Fatalf("contracts[0] reserved fields = %+v", c1)
	}
	if len(c1.Gpus) != 1 || c1.Gpus[0] != "g0" {
		t.Fatalf("contracts[0] gpus = %+v", c1.Gpus)
	}
	if contracts[1].ExternalID != "" {
		t.Fatalf("contracts[1] external_id = %q, want empty", contracts[1].ExternalID)
	}
}

// TestCreateContractFilesPassthrough asserts CreateContractRequest.Files is
// serialized into the POST /contracts body verbatim (path + content_base64
// per entry). An empty / nil Files omits the field entirely so wisp reads
// "no files to write".
func TestCreateContractFilesPassthrough(t *testing.T) {
	cases := []struct {
		name    string
		files   []ContractFile
		wantSub string // substring that must appear, "" means files must be absent
		absent  bool
	}{
		{
			name:    "present",
			files:   []ContractFile{{Path: "/etc/x", ContentBase64: "aGk="}, {Path: "/var/y", ContentBase64: "eWVw"}},
			wantSub: `"files":[{"path":"/etc/x","content_base64":"aGk="},{"path":"/var/y","content_base64":"eWVw"}]`,
		},
		{name: "nil", files: nil, absent: true},
		{name: "empty", files: []ContractFile{}, absent: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"contract_id":"c1","token":"ct1","status":"ready"}`))
			}))
			defer srv.Close()

			c := NewClient(srv.URL, "app-token", srv.Client())
			if _, err := c.CreateContract(context.Background(), CreateContractRequest{
				Image: "ubuntu:24.04",
				Files: tc.files,
			}); err != nil {
				t.Fatalf("CreateContract: %v", err)
			}
			if tc.absent {
				if contains(gotBody, `"files"`) {
					t.Fatalf("files should be omitted\n got: %s", gotBody)
				}
				return
			}
			if !contains(gotBody, tc.wantSub) {
				t.Fatalf("body missing %s\n got: %s", tc.wantSub, gotBody)
			}
		})
	}
}

func TestListContractsAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"nope"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	_, err := c.ListContracts(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *APIError, got %v", err)
	}
	if apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", apiErr.StatusCode)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
