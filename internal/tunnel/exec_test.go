package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestExecOpenJSONKeys guards the streaming-exec wire keys against drift from the
// C# server: camelCase leaseId, snake_case exit_code, rid/sid on the envelope.
func TestExecOpenJSONKeys(t *testing.T) {
	raw := `{"t":"exec.open","rid":4,"sid":11,"leaseId":"l1","command":"tail -f /var/log/x"}`
	var msg ExecOpen
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatalf("unmarshal exec.open: %v", err)
	}
	if msg.Type != TypeExecOpen || msg.Rid != 4 || msg.Sid != 11 {
		t.Fatalf("exec.open envelope = %+v", msg.Envelope)
	}
	if msg.LeaseID != "l1" || msg.Command != "tail -f /var/log/x" {
		t.Fatalf("exec.open payload = %+v", msg)
	}
}

func TestExecOpenedJSONKeys(t *testing.T) {
	b, err := json.Marshal(NewExecOpened(4, 11))
	if err != nil {
		t.Fatalf("marshal exec.opened: %v", err)
	}
	got := string(b)
	for _, want := range []string{`"t":"exec.opened"`, `"rid":4`, `"sid":11`} {
		if !strings.Contains(got, want) {
			t.Errorf("exec.opened missing %s\n got: %s", want, got)
		}
	}
}

func TestExecExitJSONKeys(t *testing.T) {
	b, err := json.Marshal(NewExecExit(11, 7))
	if err != nil {
		t.Fatalf("marshal exec.exit: %v", err)
	}
	got := string(b)
	for _, want := range []string{`"t":"exec.exit"`, `"sid":11`, `"exit_code":7`} {
		if !strings.Contains(got, want) {
			t.Errorf("exec.exit missing %s\n got: %s", want, got)
		}
	}
	// exec.exit is unsolicited (terminal), so it must not carry an rid.
	if strings.Contains(got, `"rid"`) {
		t.Errorf("exec.exit should omit rid\n got: %s", got)
	}
}
