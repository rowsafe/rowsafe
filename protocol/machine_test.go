package protocol

import (
	"encoding/json"
	"testing"
)

func TestSameMachine(t *testing.T) {
	fp := func(ids map[string]string) *MachineFingerprint { return &MachineFingerprint{IDs: ids} }
	cases := []struct {
		name        string
		a, b        *MachineFingerprint
		same, known bool
	}{
		{"same cloud instance", fp(map[string]string{"cloud": "1"}), fp(map[string]string{"cloud": "1"}), true, true},
		{"another instance", fp(map[string]string{"cloud": "1"}), fp(map[string]string{"cloud": "2"}), false, true},
		{"same firmware, another container", fp(map[string]string{"dmi": "1", "container": "a"}),
			fp(map[string]string{"dmi": "1", "container": "b"}), false, true},
		{"a kind learned since", fp(map[string]string{"cloud": "1"}), fp(map[string]string{"cloud": "1", "dmi": "9"}), true, true},
		{"nothing in common", fp(map[string]string{"cloud": "1"}), fp(map[string]string{"dmi": "1"}), false, false},
		{"a resize: same instance, new firmware UUID", fp(map[string]string{"cloud": "1", "dmi": "a"}),
			fp(map[string]string{"cloud": "1", "dmi": "b"}), true, true},
		{"another instance, same firmware UUID", fp(map[string]string{"cloud": "1", "dmi": "a"}),
			fp(map[string]string{"cloud": "2", "dmi": "a"}), false, true},
		{"no identity", fp(nil), fp(map[string]string{"dmi": "1"}), false, false},
		{"nil", nil, fp(map[string]string{"dmi": "1"}), false, false},
	}
	for _, c := range cases {
		if same, known := SameMachine(c.a, c.b); same != c.same || known != c.known {
			t.Errorf("%s: same %v known %v, want %v %v", c.name, same, known, c.same, c.known)
		}
	}
}

func TestMachineKey(t *testing.T) {
	f := &MachineFingerprint{IDs: map[string]string{"container": "c", "dmi": "d"}}
	if f.Key() != "container:c" { // an agent in a container: the container is its machine
		t.Fatalf("key %q", f.Key())
	}
	if !f.MatchesKey("container:c") || !f.MatchesKey("dmi:d") || f.MatchesKey("dmi:x") || f.MatchesKey("") {
		t.Fatal("MatchesKey")
	}
	if !f.HasKindOf("dmi:x") || f.HasKindOf("cloud:d") || f.HasKindOf("junk") {
		t.Fatal("HasKindOf")
	}
	var none *MachineFingerprint
	if none.Key() != "" || none.MatchesKey("dmi:d") {
		t.Fatal("nil fingerprint")
	}
}

// An older agent's heartbeat (no machine) and an older control plane's
// answer (no instruction) still decode.
func TestMachineHeartbeatCompatible(t *testing.T) {
	var req HeartbeatRequest
	if err := json.Unmarshal([]byte(`{"hostname":"db1","agent_version":"0.10.0"}`), &req); err != nil || req.Machine != nil || req.Held != nil {
		t.Fatalf("old heartbeat: %+v %v", req, err)
	}
	var resp HeartbeatResponse
	if err := json.Unmarshal([]byte(`{"databases":[]}`), &resp); err != nil || resp.Machine != nil {
		t.Fatalf("old answer: %+v %v", resp, err)
	}
	b, _ := json.Marshal(HeartbeatResponse{Machine: &MachineInstruction{}})
	if err := json.Unmarshal(b, &resp); err != nil || resp.Machine == nil {
		t.Fatalf("an empty instruction must reach the agent (it ends a control plane's hold): %s", b)
	}
}

func TestMachineIDString(t *testing.T) {
	f := &MachineFingerprint{IDs: map[string]string{"container": "c", "cloud": "a"}, MACs: []string{"m"}}
	if f.IDString() != "container:c,cloud:a" {
		t.Fatalf("IDString %q", f.IDString())
	}
	g := ParseMachineIDs(f.IDString())
	if same, known := SameMachine(f, g); !same || !known || len(g.MACs) != 0 {
		t.Fatalf("round trip: %+v", g)
	}
	if ParseMachineIDs("") != nil || ParseMachineIDs("evil:x,cloud:") != nil {
		t.Fatal("junk parsed")
	}
	home := &MachineFingerprint{IDs: map[string]string{"cloud": "a", "container": "h"}}
	if d := f.Distinguishing(home); d != "container:c" {
		t.Fatalf("Distinguishing %q", d)
	}
	if d := home.Distinguishing(home); d != "" {
		t.Fatalf("Distinguishing from itself %q", d)
	}
	if !f.MatchesKey(f.Distinguishing(home)) || home.MatchesKey(f.Distinguishing(home)) {
		t.Fatal("a Bind to the copy must match the copy only")
	}
}
