package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestFileReadJSONKeys guards the exact wire keys for the file.read /
// file.opened / file.eof control frames against drift from the C# server:
// camelCase leaseId, snake_case for the wisp-bound path field, and a plain
// lower-case "size" for the byte-length hint.
func TestFileReadJSONKeys(t *testing.T) {
	cases := []struct {
		name string
		v    any
		want []string
		bad  []string
	}{
		{
			name: "file.read",
			v: FileRead{
				Envelope: Envelope{Type: TypeFileRead, Rid: 1, Sid: 2},
				LeaseID:  "l1",
				Path:     "/etc/hello",
			},
			want: []string{`"t":"file.read"`, `"rid":1`, `"sid":2`, `"leaseId":"l1"`, `"path":"/etc/hello"`},
		},
		{
			name: "file.opened with size",
			v:    NewFileOpened(3, 4, ptrInt64(1024)),
			want: []string{`"t":"file.opened"`, `"rid":3`, `"sid":4`, `"size":1024`},
		},
		{
			name: "file.opened without size",
			v:    NewFileOpened(3, 4, nil),
			want: []string{`"t":"file.opened"`, `"rid":3`, `"sid":4`},
			bad:  []string{`"size"`},
		},
		{
			name: "file.eof",
			v:    NewFileEof(5),
			want: []string{`"t":"file.eof"`, `"sid":5`},
			bad:  []string{`"rid"`},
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

// TestFileReadRoundTrip verifies inbound file.read decodes as expected.
func TestFileReadRoundTrip(t *testing.T) {
	raw := `{"t":"file.read","rid":11,"sid":22,"leaseId":"l9","path":"/etc/hostname"}`
	var fr FileRead
	if err := json.Unmarshal([]byte(raw), &fr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if fr.Type != TypeFileRead || fr.Rid != 11 || fr.Sid != 22 {
		t.Fatalf("envelope lost: %+v", fr)
	}
	if fr.LeaseID != "l9" || fr.Path != "/etc/hostname" {
		t.Fatalf("fields lost: %+v", fr)
	}
}

// TestFileOpenedSizeZeroIsNotOmitted asserts that a legitimately empty file
// (size 0) still ships the size field: only a nil pointer (unknown size)
// drops it. Without that, a manager cannot distinguish "empty file" from
// "size unknown".
func TestFileOpenedSizeZeroIsNotOmitted(t *testing.T) {
	zero := int64(0)
	b, err := json.Marshal(NewFileOpened(1, 2, &zero))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(b), `"size":0`) {
		t.Fatalf("size:0 must survive the wire: %s", b)
	}
}

func ptrInt64(v int64) *int64 { return &v }
