package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rowsafe/rowsafe/internal/pgbackrest"
	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

// Cloned servers (protocol/machine.go). The agent records the machine it
// runs on (machine.json in the state directory) when it enrolls, or on its
// first start without a record. When it later finds itself on another
// machine (a copy of the disk booted elsewhere) it holds before anything
// writes to storage: no tasks, backups, Proof, monitoring or WAL pushes,
// and archive_command's guard (pgbackrest/guard.go) refuses to push. Only a
// small heartbeat goes on, so Rowsafe can tell people.

// ErrMachineHold stops a running agent that must hold from now on: it exits
// and starts again held (systemd restarts it), so nothing it started goes
// on. ErrMachineRelease is the opposite: the hold is over.
var (
	ErrMachineHold    = errors.New("this server is a copy running on another machine: holding")
	ErrMachineRelease = errors.New("the hold is over: starting again")
)

// machineCheckEvery is how often a running agent compares the machine and
// touches the seen file archive_command's guard reads.
var machineCheckEvery = 15 * time.Second

// machineRecord is machine.json.
type machineRecord struct {
	Fingerprint protocol.MachineFingerprint `json:"fingerprint"`
	RecordedAt  time.Time                   `json:"recorded_at"`
	// History are the machines recorded before (a person decided this
	// machine is the server's new home), newest first, a few.
	History []machineRecord `json:"history,omitempty"`
}

const machineHistoryMax = 5

// machineState is the agent's view of its machine.
type machineState struct {
	mu      sync.Mutex
	current *protocol.MachineFingerprint
	held    *protocol.MachineHeld
	// cloudID caches the metadata service's answer for the process: the
	// machine can't change under a running process.
	cloudOnce sync.Once
	cloudID   string
}

// machineSources are where a fingerprint comes from (tests replace them).
type machineSources struct {
	root     string                           // filesystem root ("" is /)
	metadata func(ctx context.Context) string // the cloud metadata service's instance ID
	addrs    func() ([]net.Addr, error)       // the machine's IP addresses
	now      func() time.Time
	// bootIDFile and initStatFile replace the guard's /proc files ("": the
	// real ones).
	bootIDFile, initStatFile string
}

func (a *Agent) machineSrc() machineSources {
	s := a.machineSources
	if s.metadata == nil {
		s.metadata = metadataInstanceID
	}
	if s.addrs == nil {
		s.addrs = net.InterfaceAddrs
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

func (a *Agent) machineRecordPath() string { return filepath.Join(a.cfg.StateDir, "machine.json") }

// MachineHeldPath and MachineSeenPath are the guard's files (pgbackrest.Guard).
func (c Config) MachineHeldPath() string { return filepath.Join(c.StateDir, "machine-held") }
func (c Config) MachineSeenPath() string { return filepath.Join(c.StateDir, "machine-seen") }

// archiveGuard is the guard for native archive_commands; nil (no guard)
// when the state directory isn't an absolute path archive_command can name.
func (a *Agent) archiveGuard() *pgbackrest.Guard {
	if !filepath.IsAbs(a.cfg.StateDir) {
		return nil
	}
	return &pgbackrest.Guard{HeldFile: a.cfg.MachineHeldPath(), SeenFile: a.cfg.MachineSeenPath(),
		BootIDFile: a.machineSources.bootIDFile, InitStatFile: a.machineSources.initStatFile}
}

// ---- the fingerprint ----

func hashID(kind, v string) string {
	sum := sha256.Sum256([]byte("rowsafe-machine:" + kind + ":" + v))
	return hex.EncodeToString(sum[:16])
}

// fingerprint describes the machine the agent runs on now.
func (a *Agent) fingerprint(ctx context.Context) *protocol.MachineFingerprint {
	src := a.machineSrc()
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(src.root, p))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	f := &protocol.MachineFingerprint{IDs: map[string]string{}}
	if id := cloudInitInstanceID(read); id != "" {
		f.IDs[protocol.MachineKindCloud] = hashID(protocol.MachineKindCloud, id)
	} else {
		a.machine.cloudOnce.Do(func() {
			mctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			a.machine.cloudID = src.metadata(mctx)
		})
		if id := a.machine.cloudID; id != "" {
			f.IDs[protocol.MachineKindCloud] = hashID(protocol.MachineKindCloud, id)
		}
	}
	// The firmware UUID is root's to read; the installer's unit copies it
	// to /run (a fresh tmpfs at every boot: a copy never carries it).
	for _, p := range []string{"/sys/class/dmi/id/product_uuid", "/run/rowsafe-machine/product_uuid"} {
		if id := strings.ToLower(read(p)); usableUUID(id) {
			f.IDs[protocol.MachineKindDMI] = hashID(protocol.MachineKindDMI, id)
			break
		}
	}
	// In a container that stands in for a machine (native mode), the
	// container is the machine. A docker-sidecar's container is recreated
	// at every update: it is not.
	if !a.cfg.Sidecar() && inContainer(src.root) {
		if id := containerID(filepath.Join(src.root, "/proc/self/mountinfo")); id != "" {
			f.IDs[protocol.MachineKindContainer] = hashID(protocol.MachineKindContainer, id)
		}
	}
	if id := read("/etc/machine-id"); id != "" {
		f.MachineID = hashID("machine-id", id)
	} else if id := platformMachineID(); id != "" { // Windows: MachineGuid (machine_windows.go)
		f.MachineID = hashID("machine-id", id)
	}
	if id := read("/proc/sys/kernel/random/boot_id"); id != "" {
		f.BootID = hashID("boot", id)
	}
	f.MACs = macs(filepath.Join(src.root, "/sys/class/net"))
	if addrs, err := src.addrs(); err == nil {
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLinkLocalMulticast() {
				continue
			}
			if len(f.Addresses) < 16 {
				f.Addresses = append(f.Addresses, ipn.IP.String())
			}
		}
		slices.Sort(f.Addresses)
	}
	return f
}

// cloudInitInstanceID is the instance ID cloud-init found at this boot
// (/run is a fresh tmpfs at every boot; /var/lib/cloud is copied with the
// disk, so it isn't read).
func cloudInitInstanceID(read func(string) string) string {
	if raw := read("/run/cloud-init/instance-data.json"); raw != "" {
		var d struct {
			V1 struct {
				InstanceID  string `json:"instance_id"`
				InstanceID2 string `json:"instance-id"`
			} `json:"v1"`
		}
		if json.Unmarshal([]byte(raw), &d) == nil {
			for _, id := range []string{d.V1.InstanceID, d.V1.InstanceID2} {
				if plausibleID(id) {
					return id
				}
			}
		}
	}
	if id := read("/run/cloud-init/.instance-id"); plausibleID(id) {
		return id
	}
	return ""
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

func plausibleID(id string) bool {
	return idRE.MatchString(id) && id != "iid-datasource-none" && id != "nocloud"
}

// usableUUID leaves out the placeholders some firmware has instead of a
// UUID (all zeros, all ones, the sequence many cheap boards ship with).
func usableUUID(id string) bool {
	if len(id) < 16 || !idRE.MatchString(id) {
		return false
	}
	switch strings.Trim(strings.ReplaceAll(id, "-", ""), "0") {
	case "", "ffffffffffffffffffffffffffffffff":
		return false
	}
	return id != "03000200-0400-0500-0006-000700080009" && !strings.Contains(id, "not")
}

// inContainer reports whether the agent runs in a Docker or Podman
// container.
func inContainer(root string) bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			return true
		}
	}
	return root == "" && os.Getenv("container") != ""
}

// containerIDRE finds the container's ID in its mounts (the hostname,
// hosts and resolv.conf files Docker and Podman bind in).
var containerIDRE = regexp.MustCompile(`(?:/docker/containers|/overlay-containers)/([0-9a-f]{64})/`)

func containerID(mountinfo string) string {
	f, err := os.Open(mountinfo)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if m := containerIDRE.FindStringSubmatch(sc.Text()); m != nil {
			return m[1]
		}
	}
	return ""
}

// macs are the physical-looking interfaces' addresses, hashed and sorted.
func macs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") ||
			strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "virbr") || strings.HasPrefix(name, "cni") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name, "address"))
		mac := strings.ToLower(strings.TrimSpace(string(b)))
		if err != nil || mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		if len(out) < 16 {
			out = append(out, hashID("mac", mac))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// metadataInstanceID asks the usual cloud metadata services for the
// instance's ID, all at once, within ctx (two seconds at start, once per
// process). The first in a fixed order that answers wins, so the same
// cloud always gives the same answer.
func metadataInstanceID(ctx context.Context) string {
	type probe struct {
		url     string
		headers map[string]string
		token   bool // EC2's IMDSv2: a session token first
	}
	const base = "http://169.254.169.254"
	probes := []probe{
		{url: base + "/latest/meta-data/instance-id", token: true},                                                                         // AWS, and EC2-compatible clouds
		{url: base + "/computeMetadata/v1/instance/id", headers: map[string]string{"Metadata-Flavor": "Google"}},                           // Google Cloud
		{url: base + "/metadata/instance/compute/vmId?api-version=2021-02-01&format=text", headers: map[string]string{"Metadata": "true"}}, // Azure
		{url: base + "/metadata/v1/id"},                  // DigitalOcean
		{url: base + "/hetzner/v1/metadata/instance-id"}, // Hetzner
		{url: base + "/v1/instance-v2-id"},               // Vultr
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	get := func(method, url string, headers map[string]string) string {
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			return ""
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	answers := make([]string, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := p.headers
			if p.token {
				if tok := get(http.MethodPut, base+"/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"}); tok != "" && len(tok) < 200 {
					h = map[string]string{"X-aws-ec2-metadata-token": tok}
				}
			}
			if id := get(http.MethodGet, p.url, h); plausibleID(id) {
				answers[i] = id
			}
		}()
	}
	wg.Wait()
	for _, id := range answers {
		if id != "" {
			return id
		}
	}
	return ""
}

// ---- the record and the hold ----

func (a *Agent) loadMachineRecord() (*machineRecord, error) {
	data, err := os.ReadFile(a.machineRecordPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r machineRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("reading %s: %w", a.machineRecordPath(), err)
	}
	return &r, nil
}

func (a *Agent) saveMachineRecord(r *machineRecord) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(a.machineRecordPath(), data, 0o600)
}

// recordMachine records cur as this server's machine (enrollment, or a
// first start without a record), forgetting any hold.
func (a *Agent) recordMachine(cur *protocol.MachineFingerprint) error {
	if err := a.saveMachineRecord(&machineRecord{Fingerprint: *cur, RecordedAt: a.machineSrc().now().UTC()}); err != nil {
		return err
	}
	return a.setHeld(nil)
}

// rebindMachine records cur as the server's new home (a person's decision,
// MachineInstruction.Bind), keeping the old record in the history.
func (a *Agent) rebindMachine(cur *protocol.MachineFingerprint) error {
	old, err := a.loadMachineRecord()
	if err != nil {
		return err
	}
	r := &machineRecord{Fingerprint: *cur, RecordedAt: a.machineSrc().now().UTC()}
	if old != nil {
		hist := old.History
		old.History = nil
		r.History = append([]machineRecord{*old}, hist...)
		if len(r.History) > machineHistoryMax {
			r.History = r.History[:machineHistoryMax]
		}
	}
	if err := a.saveMachineRecord(r); err != nil {
		return err
	}
	return a.setHeld(nil)
}

func (a *Agent) loadHeld() *protocol.MachineHeld {
	data, err := os.ReadFile(a.cfg.MachineHeldPath())
	if err != nil {
		return nil
	}
	var h protocol.MachineHeld
	if json.Unmarshal(data, &h) != nil || h.Reason == "" {
		// Unreadable, but there: archive_command's guard holds, so the
		// agent does too.
		h = protocol.MachineHeld{Reason: protocol.HeldUnverified, Since: a.machineSrc().now().UTC()}
	}
	return &h
}

// setHeld writes (or removes, h == nil) the held file archive_command's
// guard reads. Holding writes it before anything else happens.
func (a *Agent) setHeld(h *protocol.MachineHeld) error {
	a.machine.mu.Lock()
	a.machine.held = h
	a.machine.mu.Unlock()
	if h == nil {
		if err := os.Remove(a.cfg.MachineHeldPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, _ := json.Marshal(h)
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileAtomic(a.cfg.MachineHeldPath(), data, 0o600)
}

// touchSeen vouches for this boot of this machine to archive_command's
// guard: the seen file holds the boot's key (pgbackrest.Guard.BootKey).
func (a *Agent) touchSeen() {
	g := a.archiveGuard()
	if g == nil {
		return
	}
	key := g.BootKey()
	if cur, err := os.ReadFile(g.SeenFile); err == nil && string(cur) == key {
		return
	}
	if err := writeFileAtomic(g.SeenFile, []byte(key), 0o600); err != nil {
		a.log.Warn("writing the machine file archive_command checks failed", "path", g.SeenFile, "err", err)
	}
}

// machineVerdict compares the machine with the record (the strongest
// identity both have decides). held is nil on the server's own machine (or
// when nothing tells), and the record is brought up to date: identities
// found for the first time are added, weaker ones that changed under the
// same strongest one (a new firmware UUID after a resize) take their new
// values, the addresses and network cards are the newest.
func (a *Agent) machineVerdict(cur *protocol.MachineFingerprint) (*protocol.MachineHeld, error) {
	rec, err := a.loadMachineRecord()
	if err != nil {
		return nil, err
	}
	if rec == nil {
		a.log.Info("recorded this server's machine", "machine", cur.Key())
		return nil, a.recordMachine(cur)
	}
	same, known := protocol.SameMachine(&rec.Fingerprint, cur)
	if known && !same {
		return &protocol.MachineHeld{Reason: protocol.HeldUnverified, Since: a.machineSrc().now().UTC(),
			Recorded: rec.Fingerprint.IDsOnly()}, nil
	}
	changed := false
	if rec.Fingerprint.IDs == nil {
		rec.Fingerprint.IDs = map[string]string{}
	}
	for k, v := range cur.IDs {
		if v != "" && rec.Fingerprint.IDs[k] != v {
			if rec.Fingerprint.IDs[k] != "" {
				a.log.Info("an identity of this machine changed under the same machine (an upgrade): recorded", "kind", k)
			}
			rec.Fingerprint.IDs[k] = v
			changed = true
		}
	}
	if rec.Fingerprint.BootID != cur.BootID {
		rec.Fingerprint.BootID = cur.BootID
		changed = true
	}
	if !slices.Equal(rec.Fingerprint.Addresses, cur.Addresses) {
		if len(rec.Fingerprint.Addresses) > 0 {
			a.log.Info("this server's IP addresses changed (same machine)", "was", rec.Fingerprint.Addresses, "now", cur.Addresses)
		}
		rec.Fingerprint.Addresses = cur.Addresses
		changed = true
	}
	if !slices.Equal(rec.Fingerprint.MACs, cur.MACs) || rec.Fingerprint.MachineID != cur.MachineID {
		rec.Fingerprint.MACs, rec.Fingerprint.MachineID = cur.MACs, cur.MachineID
		changed = true
	}
	if changed {
		return nil, a.saveMachineRecord(rec)
	}
	return nil, nil
}

// machineStart decides at start whether the agent holds. enrolled says the
// agent has its identity already (agent.json): one that enrolls now
// records the machine afresh (a new server, whatever was copied).
func (a *Agent) machineStart(ctx context.Context, enrolled bool) error {
	start := time.Now()
	cur := a.fingerprint(ctx)
	// Hashed, as every request carries them. took_ms shows the metadata
	// probe can't hold up the start (two seconds at most, also where no
	// metadata service answers, as on a server of one's own).
	a.log.Info("this machine", "identities", cur.IDString(), "machine_id", cur.MachineID,
		"took_ms", time.Since(start).Milliseconds())
	a.machine.mu.Lock()
	a.machine.current = cur
	a.machine.mu.Unlock()
	if !enrolled {
		return nil // ensureEnrolled records it
	}
	prev := a.loadHeld()
	verdict, err := a.machineVerdict(cur)
	if err != nil {
		return err
	}
	switch {
	case verdict != nil && a.noAccount():
		// Without an account there is no control plane to tell a move
		// from a copy beside its original: carry on here.
		a.log.Warn("this server's disk runs on another machine than the one it was set up on; without an account "+
			"Rowsafe can't check whether the original still runs, so it carries on here. Never run both: they share one backup history.",
			"recorded_machine", verdict.Recorded.IDString(), "this_machine", cur.IDString())
		if err := a.rebindMachine(cur); err != nil {
			return err
		}
	case verdict != nil:
		if prev != nil {
			verdict.Since = prev.Since
			if prev.Reason == protocol.HeldCopy {
				verdict.Reason = prev.Reason // the control plane said so: it says when it's over
			}
		}
		a.logHold(verdict, cur)
		return a.setHeld(verdict)
	case prev != nil && prev.Reason == protocol.HeldCopy:
		// Only the control plane ends its own hold (an answer without it).
		a.machine.mu.Lock()
		a.machine.held = prev
		a.machine.mu.Unlock()
		return nil
	case prev != nil:
		a.log.Info("this server is on its own machine again: no longer holding")
		if err := a.setHeld(nil); err != nil {
			return err
		}
	}
	a.touchSeen()
	return nil
}

// noAccount: the agent's control plane is its own, on this server
// (internal/localcp).
func (a *Agent) noAccount() bool {
	return protocol.IsLocal(a.cfg.ControlURL)
}

func (a *Agent) logHold(h *protocol.MachineHeld, cur *protocol.MachineFingerprint) {
	if h.Reason == protocol.HeldCopy {
		a.log.Error("the server's own machine is running elsewhere: this is a copy, so it holds (no tasks, backups, Proof or WAL "+
			"archiving from here) and can't touch the original's backups. PostgreSQL keeps its WAL.",
			"recorded_machine", h.Recorded.IDString(), "this_machine", cur.IDString())
		return
	}
	a.log.Warn("this server runs on another machine than the one it was set up on: asking Rowsafe whether the original "+
		"still runs (a copy) or not (the server moved here). No tasks or WAL archiving until it answers; PostgreSQL keeps its WAL.",
		"recorded_machine", h.Recorded.IDString(), "this_machine", cur.IDString())
}

func (a *Agent) heldNow() *protocol.MachineHeld {
	a.machine.mu.Lock()
	defer a.machine.mu.Unlock()
	return a.machine.held
}

func (a *Agent) currentMachine() *protocol.MachineFingerprint {
	a.machine.mu.Lock()
	defer a.machine.mu.Unlock()
	return a.machine.current
}

// machineKey is the header every request carries (protocol.MachineHeader).
func (a *Agent) machineKey() string { return a.currentMachine().IDString() }

// machineLoop compares the machine while the agent runs and keeps the seen
// file fresh. On another machine (which takes a live migration that changes
// the identity: rare) it stops the agent, which starts again and asks the
// control plane.
func (a *Agent) machineLoop(ctx context.Context, stop func(error)) {
	t := time.NewTicker(machineCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := a.fingerprint(ctx)
		a.machine.mu.Lock()
		a.machine.current = cur
		a.machine.mu.Unlock()
		verdict, err := a.machineVerdict(cur)
		if err != nil {
			a.log.Warn("checking the machine failed", "err", err)
			a.touchSeen() // the record is unreadable, not different
			continue
		}
		if verdict != nil && a.noAccount() {
			if err := a.rebindMachine(cur); err != nil {
				a.log.Warn("recording the machine failed", "err", err)
			}
			continue
		}
		if verdict != nil {
			a.logHold(verdict, cur)
			if err := a.setHeld(verdict); err != nil {
				a.log.Error("writing the hold failed", "err", err)
			}
			stop(ErrMachineHold)
			return
		}
		if a.heldNow() == nil {
			a.touchSeen()
		}
	}
}

// onMachineInstruction applies the control plane's answer in a running,
// unheld agent: a hold (the server's machine is alive elsewhere: a copy
// whose disk was made before its agent recorded a machine) stops it, and it
// starts again held.
func (a *Agent) onMachineInstruction(in *protocol.MachineInstruction, stop func(error)) {
	if in == nil || (!in.Hold && !in.Wait) {
		return
	}
	cur := a.currentMachine()
	h := &protocol.MachineHeld{Reason: protocol.HeldCopy, Since: a.machineSrc().now().UTC()}
	if !in.Hold {
		h.Reason = protocol.HeldUnverified
	}
	if rec, err := a.loadMachineRecord(); err == nil && rec != nil {
		h.Recorded = rec.Fingerprint.IDsOnly()
	}
	a.logHold(h, cur)
	if err := a.setHeld(h); err != nil {
		a.log.Error("writing the hold failed", "err", err)
	}
	stop(ErrMachineHold)
}

// runHeld is the agent while it holds or waits for the control plane: a
// heartbeat with the machine and the hold every period, nothing else. It
// returns ErrMachineRelease when the hold ends (the server moved here, the
// original stopped, or the agent is back on its own machine), so the agent
// starts afresh.
func (a *Agent) runHeld(ctx context.Context) error {
	hostname, _ := os.Hostname()
	if a.updater != nil {
		if err := a.updater.Startup(); err != nil {
			return fmt.Errorf("update state: %w", err)
		}
	}
	t := time.NewTicker(a.cfg.HeartbeatPeriod)
	defer t.Stop()
	for {
		held := a.heldNow()
		if held == nil {
			return ErrMachineRelease
		}
		cur := a.fingerprint(ctx)
		a.machine.mu.Lock()
		a.machine.current = cur
		a.machine.mu.Unlock()
		// Back on the recorded machine (the disk went back): the wait is
		// over. The control plane's hold is its own to end.
		if held.Reason == protocol.HeldUnverified {
			if v, err := a.machineVerdict(cur); err == nil && v == nil {
				a.log.Info("this server is on its own machine again: no longer holding")
				if err := a.setHeld(nil); err != nil {
					return err
				}
				return ErrMachineRelease
			}
		}
		req := protocol.HeartbeatRequest{Hostname: hostname, AgentVersion: Version, Platform: release.Platform(), Mode: a.cfg.Mode,
			MachineHeartbeat: protocol.MachineHeartbeat{Machine: cur, Held: held}}
		req.Update = a.updateReport()
		resp, err := a.client.heartbeat(ctx, req)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			a.log.Warn("heartbeat failed (holding)", "err", err)
		default:
			a.updater.OnHeartbeat(resp.Update)
			if rel, err := a.heldAnswer(resp.Machine, held, cur); err != nil {
				return err
			} else if rel {
				return ErrMachineRelease
			}
		}
		if err := a.updater.Tick(ctx); err != nil {
			return err // ErrRestartForUpdate: the new version holds too
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// heldAnswer applies the control plane's answer to a held agent. It
// reports whether the hold is over.
func (a *Agent) heldAnswer(in *protocol.MachineInstruction, held *protocol.MachineHeld, cur *protocol.MachineFingerprint) (bool, error) {
	switch {
	case in == nil, in.Wait && !in.Hold:
		// An older control plane can't tell a move from a copy; a newer
		// one can't tell yet.
		return false, nil
	case in.Hold:
		if held.Reason != protocol.HeldCopy {
			h := *held
			h.Reason = protocol.HeldCopy
			a.logHold(&h, cur)
			return false, a.setHeld(&h)
		}
		return false, nil
	case in.Bind != "" && !cur.MatchesKey(in.Bind):
		return false, nil // not this machine
	}
	// The server moved here (Bind), or the control plane sees no other
	// machine alive: this machine is the server's now.
	a.log.Info("the server's former machine isn't running: this machine is the server's now, carrying on with the same backups")
	if rec, err := a.loadMachineRecord(); err == nil && rec != nil {
		if same, known := protocol.SameMachine(&rec.Fingerprint, cur); !known || same {
			return true, a.setHeld(nil)
		}
	}
	return true, a.rebindMachine(cur)
}
