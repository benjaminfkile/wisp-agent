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
		_ = json.NewEncoder(w).Encode(GetContractResponse{ContractID: "c1", Status: "ready", TTLSecondsRemaining: 42})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetContract(context.Background(), "c1")
	if err != nil {
		t.Fatalf("GetContract: %v", err)
	}
	if resp.Status != "ready" || resp.TTLSecondsRemaining != 42 {
		t.Fatalf("response = %+v", resp)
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

func TestGetCapabilities(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/images" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		// wisp's GET /images discovery document nests isolation posture under "isolation".
		_, _ = w.Write([]byte(`{"os":"windows","images":["wisp-base"],"default":"wisp-base","isolation":{"supported":["shared","vm"],"default":"shared"}}`))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "app-token", srv.Client())
	resp, err := c.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	if gotAuth != "Bearer app-token" {
		t.Fatalf("Authorization = %q, want Bearer app-token", gotAuth)
	}
	if len(resp.IsolationLevels) != 2 || resp.IsolationLevels[0] != "shared" || resp.IsolationLevels[1] != "vm" {
		t.Fatalf("isolation_levels = %+v", resp.IsolationLevels)
	}
	if resp.DefaultIsolation != "shared" {
		t.Fatalf("default_isolation = %q", resp.DefaultIsolation)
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
