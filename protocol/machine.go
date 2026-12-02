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
// same server. If both ran their backups, both would push WAL into the same
// repository and break its restore chain. So the agent records the machine
// it runs on, and when it finds itself on another one it holds: no tasks,
// no backups, no Proof, no WAL pushed (archive_command's guard), until a
// person decides what the copy is.
//
// Stage 1 (this file): the fingerprint, the hold and the alert. Later the
// control plane answers with a decision (MachineInstruction.Bind for "this
// is its new home"; a new identity for "it's a separate server").

// Machine identity kinds, strongest first. Two fingerprints are compared on
// the kinds both have: any of them differing means another machine; none in
// common means the agent can't tell (it never holds on that alone).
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

// SameMachine compares two fingerprints on the identity kinds both have.
// known is false when they have none in common: nothing says whether it is
// the same machine (the agent then carries on, and records what it found).
func SameMachine(a, b *MachineFingerprint) (same, known bool) {
	if a == nil || b == nil {
		return false, false
	}
	same = true
	for k, v := range a.IDs {
		w, ok := b.IDs[k]
		if v == "" || !ok || w == "" {
			continue
		}
		known = true
		if v != w {
			same = false
		}
	}
	return same && known, known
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

// machineKinds are the identity kinds, strongest first.
var machineKinds = []string{MachineKindCloud, MachineKindDMI, MachineKindContainer}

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
		if v != "" && w != "" && v != w {
			return k + ":" + v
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
	// HeldOtherMachine: the agent found itself on another machine than the
	// one it recorded.
	HeldOtherMachine = "other_machine"
	// HeldByControlPlane: the control plane said another machine is this
	// server (MachineInstruction.Hold), e.g. a copy made before its agent
	// recorded its machine.
	HeldByControlPlane = "control_plane"
)

// MachineHeld is an agent's hold, in its heartbeat.
type MachineHeld struct {
	Reason string    `json:"reason"` // Held*
	Since  time.Time `json:"since"`
	// Recorded is the machine the agent recorded as its home (identities
	// only), nil for HeldByControlPlane without one. A control plane that
	// hears from the copy first binds the server to it, not to the copy.
	Recorded *MachineFingerprint `json:"recorded,omitempty"`
}

// MachineHeartbeat is what the heartbeat says about the machine. Older
// agents send neither field; older control planes ignore both.
type MachineHeartbeat struct {
	Machine *MachineFingerprint `json:"machine,omitempty"`
	// Held is set while the agent holds: it then runs nothing but this
	// heartbeat (no tasks, backups, Proof, WAL pushes or monitoring), and
	// the rest of the request is empty.
	Held *MachineHeld `json:"held,omitempty"`
}

// MachineInstruction is the control plane's answer about the machine.
type MachineInstruction struct {
	// Hold: this machine isn't the server's (the control plane knows
	// another one). The agent holds until an answer without it.
	Hold bool `json:"hold,omitempty"`
	// Bind is a decision a person made: the machine that is now the
	// server's home, as an identity only it has ("container:ef56", its
	// Distinguishing identity). An agent on that machine (MatchesKey)
	// records it and stops holding.
	Bind string `json:"bind,omitempty"`
}

// MachineHeader carries the agent's machine identities (IDString) on every
// request, so the
// control plane refuses work (task claims, results) to a copy even if its
// agent didn't hold.
const MachineHeader = "X-Rowsafe-Machine"

// HostMachineCopy is a copy of a server seen on another machine, for the
// dashboard (Host.MachineCopy).
type HostMachineCopy struct {
	// IP is the address the copy's heartbeats came from.
	IP          string    `json:"ip,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	// Held: the copy's agent said it holds. The control plane gives a copy
	// no work either way.
	Held bool `json:"held"`
}
