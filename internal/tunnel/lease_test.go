package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestLeaseExecJSONKeys guards the exact wire keys for the lease/exec messages
// against drift from the C# server: camelCase ids, snake_case for the
// wisp-bound fields.
func TestLeaseExecJSONKeys(t *testing.T) {
	cases := []struct {
		name string
		v    any
		want []string
		bad  []string
	}{
		{
			name: "lease.create",
			v: LeaseCreate{
				Envelope:   Envelope{Type: TypeLeaseCreate, Rid: 1},
				LeaseID:    "l1",
				Image:      "ubuntu:24.04",
				Network:    "none",
				Resources:  LeaseResources{CPUs: 1.5, MemoryMB: 2048, Pids: 512},
				TTLSeconds: 3600,
				Userdata:   "x",
			},
			want: []string{
				`"t":"lease.create"`, `"leaseId":"l1"`, `"image":`, `"network":`,
				`"resources":`, `"cpus":`, `"memory_mb":`, `"pids":`,
				`"ttl_seconds":`, `"userdata":`,
			},
			bad: []string{`"memoryMb"`, `"ttlSeconds"`},
		},
		{
			name: "exec.run",
			v: ExecRun{
				Envelope: Envelope{Type: TypeExecRun, Rid: 2},
				LeaseID:  "l1",
				Command:  "echo hi",
			},
			want: []string{`"t":"exec.run"`, `"leaseId":"l1"`, `"command":"echo hi"`},
		},
		{
			name: "lease.release",
			v:    LeaseRelease{Envelope: Envelope{Type: TypeLeaseRelease, Rid: 3}, LeaseID: "l1"},
			want: []string{`"t":"lease.release"`, `"leaseId":"l1"`, `"rid":3`},
		},
		{
			name: "lease.accepted",
			v:    NewLeaseAccepted(4, "l1", "c1", "ready"),
			want: []string{`"t":"lease.accepted"`, `"rid":4`, `"leaseId":"l1"`, `"wispContractId":"c1"`, `"status":"ready"`},
			bad:  []string{`"wispContractID"`},
		},
		{
			name: "lease.ready",
			v:    NewLeaseReady("l1"),
			want: []string{`"t":"lease.ready"`, `"leaseId":"l1"`},
		},
		{
			name: "lease.failed",
			v:    NewLeaseFailed(5, "l1", "", "boom"),
			want: []string{`"t":"lease.failed"`, `"rid":5`, `"leaseId":"l1"`, `"error":"boom"`},
			bad:  []string{`"code"`},
		},
		{
			name: "lease.failed at_capacity",
			v:    NewLeaseFailed(5, "l1", "at_capacity", "at capacity"),
			want: []string{`"t":"lease.failed"`, `"rid":5`, `"leaseId":"l1"`, `"code":"at_capacity"`, `"error":"at capacity"`},
		},
		{
			name: "lease.released",
			v:    NewLeaseReleased(6, "l1"),
			want: []string{`"t":"lease.released"`, `"rid":6`, `"leaseId":"l1"`},
		},
		{
			name: "exec.result",
			v:    NewExecResult(7, "out", "err", 3),
			want: []string{`"t":"exec.result"`, `"rid":7`, `"stdout":"out"`, `"stderr":"err"`, `"exit_code":3`},
			bad:  []string{`"exitCode"`},
		},
		{
			name: "lease.ended",
			v:    NewLeaseEnded("l1", "expired"),
			want: []string{`"t":"lease.ended"`, `"leaseId":"l1"`, `"reason":"expired"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.v)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			s := string(b)
			for _, k := range tc.want {
				if !strings.Contains(s, k) {
					t.Errorf("%s missing key %s\n got: %s", tc.name, k, s)
				}
			}
			for _, k := range tc.bad {
				if strings.Contains(s, k) {
					t.Errorf("%s contains forbidden key %s\n got: %s", tc.name, k, s)
				}
			}
		})
	}
}

// TestLeaseCreateRoundTrip verifies inbound lease.create decodes as expected.
func TestLeaseCreateRoundTrip(t *testing.T) {
	raw := `{"t":"lease.create","rid":11,"leaseId":"l9","image":"alpine:3.20","network":"bridge",` +
		`"resources":{"cpus":2,"memory_mb":1024,"pids":256},"ttl_seconds":900,"userdata":"u"}`
	var lc LeaseCreate
	if err := json.Unmarshal([]byte(raw), &lc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if lc.Type != TypeLeaseCreate || lc.Rid != 11 || lc.LeaseID != "l9" {
		t.Fatalf("envelope/id lost: %+v", lc)
	}
	if lc.Resources.CPUs != 2 || lc.Resources.MemoryMB != 1024 || lc.Resources.Pids != 256 {
		t.Fatalf("resources lost: %+v", lc.Resources)
	}
	if lc.TTLSeconds != 900 || lc.Image != "alpine:3.20" || lc.Network != "bridge" {
		t.Fatalf("fields lost: %+v", lc)
	}
	// env is optional: absent in this frame → nil map.
	if lc.Env != nil {
		t.Fatalf("env should be nil when absent: %+v", lc.Env)
	}
}

// TestLeaseCreateFiles verifies the optional files array decodes when present
// and is omitted from the encoding when empty/nil, keeping the wire
// byte-compatible with older manager versions that never send files.
func TestLeaseCreateFiles(t *testing.T) {
	raw := `{"t":"lease.create","rid":13,"leaseId":"l1","files":[` +
		`{"path":"/etc/hello","content_base64":"aGVsbG8="},` +
		`{"path":"/var/config.json","content_base64":"e30="}]}`
	var lc LeaseCreate
	if err := json.Unmarshal([]byte(raw), &lc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(lc.Files) != 2 {
		t.Fatalf("files decoded wrong: %+v", lc.Files)
	}
	if lc.Files[0].Path != "/etc/hello" || lc.Files[0].ContentBase64 != "aGVsbG8=" {
		t.Fatalf("files[0] = %+v", lc.Files[0])
	}
	if lc.Files[1].Path != "/var/config.json" || lc.Files[1].ContentBase64 != "e30=" {
		t.Fatalf("files[1] = %+v", lc.Files[1])
	}

	// Re-encoding carries the array back out with wisp-shaped keys.
	b, err := json.Marshal(lc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"files":[`) {
		t.Fatalf("files not re-encoded: %s", b)
	}
	if !strings.Contains(string(b), `"content_base64":"aGVsbG8="`) {
		t.Fatalf("file content_base64 key missing: %s", b)
	}

	// omitempty: an empty/nil files is dropped from the wire form.
	b, err = json.Marshal(LeaseCreate{Envelope: Envelope{Type: TypeLeaseCreate}, LeaseID: "l1"})
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if strings.Contains(string(b), `"files"`) {
		t.Fatalf("empty files should be omitted: %s", b)
	}
}

// TestLeaseCreateEnv verifies the optional env map decodes when present and is
// omitted from the encoding when empty.
func TestLeaseCreateEnv(t *testing.T) {
	raw := `{"t":"lease.create","rid":12,"leaseId":"l1","env":{"FOO":"bar","BAZ":"qux"}}`
	var lc LeaseCreate
	if err := json.Unmarshal([]byte(raw), &lc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if lc.Env["FOO"] != "bar" || lc.Env["BAZ"] != "qux" {
		t.Fatalf("env decoded wrong: %+v", lc.Env)
	}

	// Re-encoding carries env back out.
	b, err := json.Marshal(lc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"env":`) || !strings.Contains(string(b), `"FOO":"bar"`) {
		t.Fatalf("env not re-encoded: %s", b)
	}

	// omitempty: an empty/nil env is dropped from the wire form.
	b, err = json.Marshal(LeaseCreate{Envelope: Envelope{Type: TypeLeaseCreate}, LeaseID: "l1"})
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if strings.Contains(string(b), `"env"`) {
		t.Fatalf("empty env should be omitted: %s", b)
	}
}
