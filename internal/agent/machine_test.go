package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

// fakeMachine is a filesystem root that looks like a machine.
type fakeMachine struct {
	root  string
	addrs []string
	cloud string // the metadata service's answer
}

func newFakeMachine(t *testing.T) *fakeMachine {
	t.Helper()
	return &fakeMachine{root: t.TempDir(), addrs: []string{"203.0.113.10/24"}}
}

func (m *fakeMachine) write(t *testing.T, path, content string) {
	t.Helper()
	p := filepath.Join(m.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// container makes it a Docker container with the given ID.
func (m *fakeMachine) container(t *testing.T, id string) {
	m.write(t, "/.dockerenv", "")
	m.write(t, "/proc/self/mountinfo", "1 0 0:1 / / rw - overlay overlay rw\n"+
		"2 1 254:1 /docker/containers/"+id+"/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n")
}

func (m *fakeMachine) sources() machineSources {
	return machineSources{
		root:     m.root,
		metadata: func(context.Context) string { return m.cloud },
		addrs: func() ([]net.Addr, error) {
			var out []net.Addr
			for _, a := range m.addrs {
				ip, n, _ := net.ParseCIDR(a)
				n.IP = ip
				out = append(out, n)
			}
			return out, nil
		},
	}
}

func machineAgent(t *testing.T, m *fakeMachine) *Agent {
	t.Helper()
	return &Agent{cfg: Config{StateDir: t.TempDir(), HeartbeatPeriod: 10 * time.Millisecond},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), machineSources: m.sources()}
}

const (
	ctrA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ctrB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestFingerprintSources(t *testing.T) {
	m := newFakeMachine(t)
	m.write(t, "/run/cloud-init/instance-data.json", `{"v1": {"instance_id": "i-0abc123"}}`)
	m.write(t, "/run/rowsafe-machine/product_uuid", "4C4C4544-0042-3510-8052-B4C04F4E4B32\n")
	m.write(t, "/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	m.write(t, "/sys/class/net/eth0/address", "52:54:00:12:34:56\n")
	m.write(t, "/sys/class/net/lo/address", "00:00:00:00:00:00\n")
	m.write(t, "/sys/class/net/veth1234/address", "aa:bb:cc:dd:ee:ff\n")
	m.container(t, ctrA)
	a := machineAgent(t, m)
	f := a.fingerprint(context.Background())
	for _, k := range []string{protocol.MachineKindCloud, protocol.MachineKindDMI, protocol.MachineKindContainer} {
		if f.IDs[k] == "" {
			t.Fatalf("no %s identity: %+v", k, f)
		}
	}
	if strings.Contains(f.IDs[protocol.MachineKindCloud], "i-0abc123") || len(f.IDs[protocol.MachineKindCloud]) != 32 {
		t.Fatalf("identities must be hashed: %q", f.IDs[protocol.MachineKindCloud])
	}
	if f.Key() != "container:"+f.IDs[protocol.MachineKindContainer] || f.BootID != "" {
		t.Fatalf("key %q, want the container first (an agent in a container is its own machine)", f.Key())
	}
	if len(f.MACs) != 1 || f.MachineID == "" || len(f.Addresses) != 1 || f.Addresses[0] != "203.0.113.10" {
		t.Fatalf("supporting signals: %+v", f)
	}
	// The firmware UUID is the same, whatever case it is written in.
	m.write(t, "/run/rowsafe-machine/product_uuid", "4c4c4544-0042-3510-8052-b4c04f4e4b32")
	if g := a.fingerprint(context.Background()); g.IDs[protocol.MachineKindDMI] != f.IDs[protocol.MachineKindDMI] {
		t.Fatal("the firmware UUID's case changed the identity")
	}

	// A docker-sidecar's container is recreated on every update: not a
	// machine. Placeholder firmware UUIDs and cloud-init's "no datasource"
	// aren't identities.
	a.cfg.Mode = ModeDockerSidecar
	m.write(t, "/run/rowsafe-machine/product_uuid", "03000200-0400-0500-0006-000700080009")
	m.write(t, "/run/cloud-init/instance-data.json", `{"v1": {"instance_id": "iid-datasource-none"}}`)
	f = a.fingerprint(context.Background())
	if len(f.IDs) != 0 || f.Key() != "" {
		t.Fatalf("identities %v, want none", f.IDs)
	}
}

func TestFingerprintMetadataOnlyWithoutCloudInit(t *testing.T) {
	m := newFakeMachine(t)
	calls := 0
	src := m.sources()
	src.metadata = func(context.Context) string { calls++; return "1234567" }
	a := machineAgent(t, m)
	a.machineSources = src
	for range 3 {
		if f := a.fingerprint(context.Background()); f.IDs[protocol.MachineKindCloud] == "" {
			t.Fatal("no identity from the metadata service")
		}
	}
	if calls != 1 {
		t.Fatalf("the metadata service was asked %d times, want once per process", calls)
	}
}

func TestMachineVerdict(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	ctx := context.Background()

	// First start: recorded, not held.
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("first start: held %v, err %v", a.heldNow(), err)
	}
	rec, err := a.loadMachineRecord()
	if err != nil || rec == nil || rec.Fingerprint.Key() == "" {
		t.Fatalf("no record: %v %v", rec, err)
	}
	if _, err := os.Stat(a.cfg.MachineSeenPath()); err != nil {
		t.Fatal("the agent didn't vouch for its machine (seen file)")
	}

	// Same machine, new IP: recorded, carries on.
	m.addrs = []string{"198.51.100.7/24"}
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("new IP: held %v, err %v", a.heldNow(), err)
	}
	if rec, _ := a.loadMachineRecord(); rec.Fingerprint.Addresses[0] != "198.51.100.7" {
		t.Fatalf("the new IP wasn't recorded: %v", rec.Fingerprint.Addresses)
	}

	// A kind found for the first time (the installer's unit now hands over
	// the firmware UUID) is learned, not a new machine.
	m.write(t, "/run/rowsafe-machine/product_uuid", "4c4c4544-0042-3510-8052-b4c04f4e4b32")
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("new kind: held %v, err %v", a.heldNow(), err)
	}
	if rec, _ := a.loadMachineRecord(); rec.Fingerprint.IDs[protocol.MachineKindDMI] == "" {
		t.Fatal("the firmware UUID wasn't learned")
	}

	// The disk in another container (a copy): held, the held file written.
	seen, _ := os.Stat(a.cfg.MachineSeenPath())
	m.container(t, ctrB)
	time.Sleep(10 * time.Millisecond)
	if err := a.machineStart(ctx, true); err != nil {
		t.Fatal(err)
	}
	h := a.heldNow()
	if h == nil || h.Reason != protocol.HeldUnverified || h.Recorded == nil || h.Recorded.IDs[protocol.MachineKindContainer] == "" {
		t.Fatalf("a copy isn't held: %+v", h)
	}
	if _, err := os.Stat(a.cfg.MachineHeldPath()); err != nil {
		t.Fatal("no held file for archive_command's guard")
	}
	if now, _ := os.Stat(a.cfg.MachineSeenPath()); now.ModTime() != seen.ModTime() {
		t.Fatal("a held agent vouched for its machine")
	}
	// Restarting on the copy keeps holding, since the first time.
	since := h.Since
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() == nil || !a.heldNow().Since.Equal(since) {
		t.Fatalf("restart on the copy: %+v %v", a.heldNow(), err)
	}

	// Back on its own machine (the disk went back): no longer held.
	m.container(t, ctrA)
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("back home: held %v, err %v", a.heldNow(), err)
	}
	if _, err := os.Stat(a.cfg.MachineHeldPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the held file is still there")
	}
}

func TestMachineVerdictNothingInCommonDoesNotHold(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	if err := a.machineStart(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	// Now only a firmware UUID: nothing to compare with the record.
	os.Remove(filepath.Join(m.root, "/.dockerenv"))
	m.write(t, "/run/rowsafe-machine/product_uuid", "4c4c4544-0042-3510-8052-b4c04f4e4b32")
	if err := a.machineStart(context.Background(), true); err != nil || a.heldNow() != nil {
		t.Fatalf("held %v, err %v", a.heldNow(), err)
	}
}

func TestEnrollingRecordsTheMachineAfresh(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrB)
	a := machineAgent(t, m)
	// A copied record of another machine, and its hold.
	old := &machineRecord{Fingerprint: protocol.MachineFingerprint{IDs: map[string]string{protocol.MachineKindContainer: "x"}}}
	if err := a.saveMachineRecord(old); err != nil {
		t.Fatal(err)
	}
	if err := a.setHeld(&protocol.MachineHeld{Reason: protocol.HeldUnverified}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(protocol.EnrollResponse{HostID: "h_new", AgentToken: "rsa_x"})
	}))
	defer srv.Close()
	a.cfg.ControlURL, a.cfg.EnrollToken = srv.URL, "rse_x"
	if err := a.machineStart(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if err := a.ensureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec, _ := a.loadMachineRecord()
	if rec.Fingerprint.Key() != a.currentMachine().Key() || a.heldNow() != nil {
		t.Fatalf("enrolling didn't record this machine: %+v held %+v", rec.Fingerprint, a.heldNow())
	}
	if _, err := os.Stat(a.cfg.MachineHeldPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the copied hold survived enrolling as a new server")
	}
}

// heldControl is a control plane for a held agent.
type heldControl struct {
	mu         sync.Mutex
	heartbeats []protocol.HeartbeatRequest
	headers    []string
	claims     int
	answer     *protocol.MachineInstruction
}

func (f *heldControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headers = append(f.headers, r.Header.Get(protocol.MachineHeader))
	switch r.URL.Path {
	case "/v1/agent/heartbeat":
		var req protocol.HeartbeatRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.heartbeats = append(f.heartbeats, req)
		json.NewEncoder(w).Encode(protocol.HeartbeatResponse{Databases: []protocol.DatabaseSpec{{ID: "db_1"}}, Machine: f.answer})
	default:
		f.claims++
		w.Write([]byte(`{}`))
	}
}

func TestRunHeld(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	ctx := context.Background()
	if err := a.machineStart(ctx, true); err != nil {
		t.Fatal(err)
	}
	m.container(t, ctrB) // the copy
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() == nil {
		t.Fatalf("not held: %v", err)
	}
	fc := &heldControl{}
	srv := httptest.NewServer(fc)
	defer srv.Close()
	a.client = newControlClient(srv.URL, "rsa_x")
	a.client.machine = a.machineKey

	// An older control plane says nothing about machines: the agent holds
	// on, sending only its machine and hold.
	hctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	err := a.runHeld(hctx)
	cancel()
	if err != nil {
		t.Fatalf("runHeld: %v", err)
	}
	fc.mu.Lock()
	if len(fc.heartbeats) < 2 || fc.claims != 0 {
		t.Fatalf("heartbeats %d, claims %d", len(fc.heartbeats), fc.claims)
	}
	hb := fc.heartbeats[0]
	if hb.Held == nil || hb.Held.Reason != protocol.HeldUnverified || hb.Machine.Key() != a.currentMachine().Key() ||
		len(hb.Archivers) != 0 || hb.Storage != nil {
		t.Fatalf("held heartbeat: %+v", hb)
	}
	if fc.headers[0] != a.currentMachine().IDString() || fc.headers[0] == "" {
		t.Fatalf("machine header %q", fc.headers[0])
	}
	if a.watchedDatabases() != nil {
		t.Fatal("a held agent took the databases from the answer")
	}
	// The original is alive: a copy. It holds on, and says so.
	fc.answer = &protocol.MachineInstruction{Hold: true}
	fc.mu.Unlock()
	hctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
	if err := a.runHeld(hctx); err != nil {
		t.Fatalf("runHeld while a copy: %v", err)
	}
	cancel()
	if a.heldNow().Reason != protocol.HeldCopy || a.loadHeld().Reason != protocol.HeldCopy {
		t.Fatalf("hold after the control plane's answer: %+v", a.heldNow())
	}
	// The original stopped: the server moved here, and carries on.
	fc.mu.Lock()
	fc.answer = &protocol.MachineInstruction{Bind: "container:" + a.currentMachine().IDs[protocol.MachineKindContainer]}
	fc.mu.Unlock()
	if err := a.runHeld(ctx); !errors.Is(err, ErrMachineRelease) {
		t.Fatalf("runHeld after the decision: %v", err)
	}
	rec, _ := a.loadMachineRecord()
	if !rec.Fingerprint.MatchesKey(a.currentMachine().Key()) || len(rec.History) != 1 {
		t.Fatalf("record after the decision: %+v", rec)
	}
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("still held after the decision: %v", err)
	}
}

func TestControlPlaneHold(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	ctx := context.Background()
	if err := a.machineStart(ctx, true); err != nil {
		t.Fatal(err)
	}
	var stopped error
	a.onMachineInstruction(&protocol.MachineInstruction{}, func(err error) { stopped = err })
	if stopped != nil {
		t.Fatal("an answer without a hold stopped the agent")
	}
	a.onMachineInstruction(&protocol.MachineInstruction{Hold: true}, func(err error) { stopped = err })
	if !errors.Is(stopped, ErrMachineHold) || a.heldNow() == nil || a.heldNow().Reason != protocol.HeldCopy {
		t.Fatalf("the control plane's hold: %v %+v", stopped, a.heldNow())
	}
	// It survives a restart on the same machine: only the control plane
	// ends it.
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() == nil {
		t.Fatalf("restart: %v %+v", err, a.heldNow())
	}
	held := a.heldNow()
	if rel, _ := a.heldAnswer(nil, held, a.currentMachine()); rel {
		t.Fatal("an older control plane's silence ended the hold")
	}
	if rel, _ := a.heldAnswer(&protocol.MachineInstruction{Wait: true}, held, a.currentMachine()); rel {
		t.Fatal("ended while the control plane can't tell yet")
	}
	if rel, _ := a.heldAnswer(&protocol.MachineInstruction{Hold: true}, held, a.currentMachine()); rel {
		t.Fatal("ended while the control plane still holds")
	}
	if rel, err := a.heldAnswer(&protocol.MachineInstruction{}, held, a.currentMachine()); !rel || err != nil || a.heldNow() != nil {
		t.Fatalf("the control plane ended its hold: %v %v", rel, err)
	}
}

func TestMachineLoopStopsOnAnotherMachine(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	if err := a.machineStart(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	old := machineCheckEvery
	machineCheckEvery = 5 * time.Millisecond
	defer func() { machineCheckEvery = old }()
	m.container(t, ctrB)
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	go func() { a.machineLoop(ctx, cancel); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the machine loop didn't stop the agent")
	}
	if !errors.Is(context.Cause(ctx), ErrMachineHold) || a.heldNow() == nil {
		t.Fatalf("cause %v held %+v", context.Cause(ctx), a.heldNow())
	}
}

func TestNativeArchiveCommandIsGuarded(t *testing.T) {
	a := &Agent{cfg: Config{StateDir: "/var/lib/rowsafe", ConfigDir: "/etc/rowsafe/pgbackrest", PgBackRestBin: "/usr/bin/pgbackrest"}}
	db := protocol.DatabaseSpec{ID: "db_1", Name: "app", Stanza: "app"}
	cmd, err := a.nativeArchiveCommand(db)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cmd, "test ! -e /var/lib/rowsafe/machine-held && ") || !a.ownArchiveCommand(db)(cmd) {
		t.Fatalf("archive_command %q", cmd)
	}
}

// The same machine after an upgrade: the strongest identity decides, the
// others take their new values.
func TestMachineUpgradeIsTheSameMachine(t *testing.T) {
	m := newFakeMachine(t)
	m.write(t, "/run/cloud-init/instance-data.json", `{"v1": {"instance_id": "12345"}}`)
	m.write(t, "/run/rowsafe-machine/product_uuid", "4c4c4544-0042-3510-8052-b4c04f4e4b32")
	m.write(t, "/sys/class/net/eth0/address", "52:54:00:12:34:56\n")
	a := machineAgent(t, m)
	ctx := context.Background()
	if err := a.machineStart(ctx, true); err != nil {
		t.Fatal(err)
	}
	// A resize: new firmware UUID, new network card, new IP; same instance.
	m.write(t, "/run/rowsafe-machine/product_uuid", "9c9c9544-0042-3510-8052-b4c04f4e4b99")
	m.write(t, "/sys/class/net/eth0/address", "52:54:00:aa:bb:cc\n")
	m.addrs = []string{"192.0.2.44/24"}
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() != nil {
		t.Fatalf("after a resize: held %+v, err %v", a.heldNow(), err)
	}
	rec, _ := a.loadMachineRecord()
	if rec.Fingerprint.IDs[protocol.MachineKindDMI] != a.currentMachine().IDs[protocol.MachineKindDMI] {
		t.Fatal("the new firmware UUID wasn't recorded")
	}
	// Another instance: another machine, whatever else matches.
	m.write(t, "/run/cloud-init/instance-data.json", `{"v1": {"instance_id": "67890"}}`)
	if err := a.machineStart(ctx, true); err != nil || a.heldNow() == nil {
		t.Fatalf("another instance isn't held: %v", err)
	}
}

// Without an account no control plane can tell a move from a copy: the
// agent carries on, on the new machine.
func TestMachineNoAccountCarriesOn(t *testing.T) {
	m := newFakeMachine(t)
	m.container(t, ctrA)
	a := machineAgent(t, m)
	a.cfg.ControlURL = protocol.LocalControlURL
	if err := a.machineStart(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	m.container(t, ctrB)
	if err := a.machineStart(context.Background(), true); err != nil || a.heldNow() != nil {
		t.Fatalf("held %+v, err %v", a.heldNow(), err)
	}
	if rec, _ := a.loadMachineRecord(); !rec.Fingerprint.MatchesKey("container:"+a.currentMachine().IDs[protocol.MachineKindContainer]) || len(rec.History) != 1 {
		t.Fatalf("record %+v", rec)
	}
}
