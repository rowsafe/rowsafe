package protocol

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Cloned servers. A server's agent is known to the control plane only by
// its token (/etc/rowsafe/agent.env), so a copy of the server's disk booted
// on another machine (a disk image, a snapshot, a cloned VM) reports as the
// same server. If both pushed WAL into the same repository, its restore
// chain would break. So the agent records the machine it runs on. On
// another machine it waits for the control plane, pushing nothing
// (archive_command's guard) and running no tasks:
//
//   - the recorded machine is silent (the server moved: a snapshot on a
//     bigger machine, the old one stopped): the control plane binds the
//     server to the new machine (MachineInstruction.Bind) and it carries on,
//     same backups, nothing to alert;
//   - the recorded machine is alive too: this is a copy running beside it.
//     It holds (MachineInstruction.Hold) and people are told.
//
// The same machine after an upgrade (resize, reboot, new IP, OS or
// PostgreSQL upgrade) is the same machine: the strongest identity both
// fingerprints have decides, and the rest is only recorded.

// Machine identity kinds. Two fingerprints are compared on the strongest
// kind both have (machineKinds): it alone decides, so a firmware UUID that
// changed under the same cloud instance (a resize) is still the same
// machine. None in common: nobody can tell (never treated as another
// machine).
const (
	// MachineKindCloud is the cloud instance ID (cloud-init's instance
	// data, or the provider's metadata service).
	MachineKindCloud = "cloud"
	// MachineKindDMI is the firmware's system UUID
	// (/sys/class/dmi/id/product_uuid, readable by root only: the
	// installer's unit hands it to the agent at each start).
	MachineKindDMI = "dmi"
	// MachineKindContainer is the container's ID, for an agent in native
	// mode inside a container that stands in for a machine. Not used in
	// docker-sidecar mode, where a container is recreated on every update.
	MachineKindContainer = "container"
)

// MachineFingerprint describes the machine an agent runs on. Identity
// values are hashed (sha256, hex, shortened): the control plane compares
// them and never needs the values themselves.
type MachineFingerprint struct {
	// IDs are the identities found, by kind (MachineKind*).
	IDs map[string]string `json:"ids,omitempty"`
	// MachineID is /etc/machine-id, hashed. Copied with the disk, so it
	// only supports the IDs (never decides).
	MachineID string `json:"machine_id,omitempty"`
	// MACs are the network interfaces' hardware addresses, hashed and
	// sorted. Supporting only: a new network card isn't a new machine.
	MACs []string `json:"macs,omitempty"`
	// Addresses are the machine's own IP addresses (informative: a new IP
	// on the same machine is recorded, never treated as another machine).
	Addresses []string `json:"addresses,omitempty"`
	// BootID is this boot's ID (/proc/sys/kernel/random/boot_id), hashed:
	// a machine has one at a time, so two alternating in heartbeats are two
	// machines, even ones with no identity above.
	BootID string `json:"boot_id,omitempty"`
}

// Key is the fingerprint's identity as one string, the strongest kind
// first ("cloud:ab12..."), or "" when the machine has no identity Rowsafe
// can rely on. The control plane binds a server to a key.
func (f *MachineFingerprint) Key() string {
	if f == nil {
		return ""
	}
	for _, k := range machineKinds {
		if v := f.IDs[k]; v != "" {
			return k + ":" + v
		}
	}
	return ""
}

// SameMachine compares two fingerprints on the strongest identity kind both
// have. known is false when they have none in common: nothing says whether
// it is the same machine (treated as the same, and recorded).
func SameMachine(a, b *MachineFingerprint) (same, known bool) {
	if a == nil || b == nil {
		return false, false
	}
	for _, k := range machineKinds {
		v, w := a.IDs[k], b.IDs[k]
		if v != "" && w != "" {
			return v == w, true
		}
	}
	return false, false
}

// MatchesKey reports whether f has the identity key (MachineFingerprint.Key
// of another fingerprint): the control plane's binding is a key, and an
// agent that learned a new kind since (the installer's unit now hands it
// the firmware UUID) still matches on the kind the key names.
func (f *MachineFingerprint) MatchesKey(key string) bool {
	if f == nil || key == "" {
		return false
	}
	for k, v := range f.IDs {
		if v != "" && k+":"+v == key {
			return true
		}
	}
	return false
}

// machineKinds are the identity kinds, strongest first. An agent inside a
// container (native mode) is its own machine: the container comes first, the
// cloud instance and firmware it shares with its neighbours after.
var machineKinds = []string{MachineKindContainer, MachineKindCloud, MachineKindDMI}

// IDString is all of f's identities as one string ("cloud:ab12,dmi:cd34"),
// strongest first: what MachineHeader carries.
func (f *MachineFingerprint) IDString() string {
	if f == nil {
		return ""
	}
	var parts []string
	for _, k := range machineKinds {
		if v := f.IDs[k]; v != "" {
			parts = append(parts, k+":"+v)
		}
	}
	return strings.Join(parts, ",")
}

// ParseMachineIDs reads an IDString (from MachineHeader) back; nil when it
// has no identity of a known kind.
func ParseMachineIDs(s string) *MachineFingerprint {
	f := &MachineFingerprint{IDs: map[string]string{}}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if ok && v != "" && len(v) <= 128 && slices.Contains(machineKinds, k) {
			f.IDs[k] = v
		}
	}
	if len(f.IDs) == 0 {
		return nil
	}
	return f
}

// IDsOnly is f without its supporting signals (for MachineHeld.Recorded).
func (f *MachineFingerprint) IDsOnly() *MachineFingerprint {
	if f == nil {
		return nil
	}
	return &MachineFingerprint{IDs: maps.Clone(f.IDs)}
}

// Distinguishing is the first of f's identities, strongest first, that
// differs from home's: what tells this machine from the server's home
// ("container:ef56" when both run on one virtual machine). "" when none
// differs.
func (f *MachineFingerprint) Distinguishing(home *MachineFingerprint) string {
	if f == nil || home == nil {
		return ""
	}
	for _, k := range machineKinds {
		v, w := f.IDs[k], home.IDs[k]
		if v != "" && w != "" {
			if v != w {
				return k + ":" + v
			}
			return ""
		}
	}
	return ""
}

// HasKindOf reports whether f has an identity of the kind key names.
func (f *MachineFingerprint) HasKindOf(key string) bool {
	kind, _, ok := strings.Cut(key, ":")
	return ok && f != nil && f.IDs[kind] != ""
}

// Reasons an agent holds (MachineHeld.Reason).
const (
	// HeldUnverified: the agent found itself on another machine than the
	// one it recorded, and waits for the control plane: a move carries on
	// (Bind), a copy beside a live original holds (Hold).
	HeldUnverified = "unverified"
	// HeldCopy: the control plane said the server's machine is alive
	// elsewhere (MachineInstruction.Hold): this is a copy.
	HeldCopy = "copy"
)

// MachineHeld is an agent's hold, in its heartbeat.
type MachineHeld struct {
	Reason string    `json:"reason"` // Held*
	Since  time.Time `json:"since"`
	// Recorded is the machine the agent recorded as its home (identities
	// only), nil when it had none. A control plane that hears from the copy
	// first binds the server to it, not to the copy.
	Recorded *MachineFingerprint `json:"recorded,omitempty"`
}

// MachineHeartbeat is what the heartbeat says about the machine. Older
// agents send neither field; older control planes ignore both.
type MachineHeartbeat struct {
	Machine *MachineFingerprint `json:"machine,omitempty"`
	// Held is set while the agent holds or waits for the control plane's
	// verdict: it then runs nothing but this heartbeat (no tasks, backups,
	// Proof, WAL pushes or monitoring), and the rest of the request is
	// empty.
	Held *MachineHeld `json:"held,omitempty"`
}

// MachineInstruction is the control plane's answer about the machine. An
// agent that reports its machine always gets one from a control plane that
// knows machines; older control planes never send it.
type MachineInstruction struct {
	// Hold: the server's machine is alive elsewhere: this is a copy. The
	// agent holds until an answer without it.
	Hold bool `json:"hold,omitempty"`
	// Wait: the server's machine was heard from moments ago, and nothing
	// tells yet whether it stopped (a move) or still runs (a copy): keep
	// waiting, pushing nothing.
	Wait bool `json:"wait,omitempty"`
	// Bind: this machine is now the server's (it moved here), as an
	// identity only it has ("container:ef56", its Distinguishing identity
	// against the former one). An agent on that machine (MatchesKey)
	// records it and carries on.
	Bind string `json:"bind,omitempty"`
}

// MachineHeader carries the agent's machine identities (IDString) on every
// request, so the control plane gives a copy no task even if its agent
// didn't hold.
const MachineHeader = "X-Rowsafe-Machine"

// HostMachineCopy is a second machine using a server's identity while the
// server's own machine runs too, for the dashboard (Host.MachineCopy).
type HostMachineCopy struct {
	// IP is the address the copy's heartbeats came from; OriginalIP the
	// server's own machine's.
	IP          string    `json:"ip,omitempty"`
	OriginalIP  string    `json:"original_ip,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	// Held: the copy's agent holds (it pushes no WAL and runs no task).
	Held bool `json:"held"`
	// Unattributed: two machines alternate on the identity but can't be
	// told apart (agents too old to report their machine, or machines with
	// no identity): neither holds by itself; updating the agent or turning
	// the copy off stops it.
	Unattributed bool `json:"unattributed,omitempty"`
}
