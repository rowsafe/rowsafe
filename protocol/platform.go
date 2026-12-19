package protocol

import (
	"reflect"
	"strings"
)

// Platforms the agent runs on, as the heartbeat reports them
// (HeartbeatRequest.Platform, release.Platform(): GOOS/GOARCH, such as
// "linux/amd64" or "windows/arm64").
const (
	PlatformLinux   = "linux"
	PlatformWindows = "windows"
)

// PlatformOS is the operating system part of a platform ("windows" for
// "windows/amd64"), lowercased; "" for "".
func PlatformOS(platform string) string {
	goos, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(platform)), "/")
	return goos
}

// IsWindows reports whether the agent's platform is Windows.
func IsWindows(platform string) bool { return PlatformOS(platform) == PlatformWindows }

// windowsFeatures is what the agent does on Windows today (Preview 1):
// Pulse (monitoring, health findings, alerts, slow queries), the Apply fix
// actions that are plain SQL, and Databases & users. Everything that needs
// pgBackRest, systemd, sudo, Unix sockets, Docker or the root helpers
// (backups, Proof, Rewind, Marks, restarts, standbys, pooling, updates,
// upgrades, settings files...) is off until it works there end to end.
var windowsFeatures = EngineFeatures{Monitoring: true, Fixes: true, DBAdmin: true}

// allFeatures has every feature on: the mask of a platform that limits
// nothing.
var allFeatures = func() EngineFeatures {
	var f EngineFeatures
	v := reflect.ValueOf(&f).Elem()
	for i := 0; i < v.NumField(); i++ {
		v.Field(i).SetBool(true)
	}
	return f
}()

// PlatformFeatures is the mask of what the agent can do on a platform,
// whatever the engine: Linux (and macOS, and "" for an agent too old to
// say) limits nothing; Windows is windowsFeatures. An engine's features
// on a host are EffectiveFeatures: what the engine supports and the
// platform allows.
func PlatformFeatures(platform string) EngineFeatures {
	if IsWindows(platform) {
		return windowsFeatures
	}
	return allFeatures
}

// And is the features both f and o have.
func (f EngineFeatures) And(o EngineFeatures) EngineFeatures {
	out := f
	v, w := reflect.ValueOf(&out).Elem(), reflect.ValueOf(o)
	for i := 0; i < v.NumField(); i++ {
		v.Field(i).SetBool(v.Field(i).Bool() && w.Field(i).Bool())
	}
	return out
}

// EffectiveFeatures is what works for a database of engine on a host of
// platform: the engine's features (Features) that the platform allows
// (PlatformFeatures). The control plane refuses, and the dashboard hides,
// the rest, saying it isn't available on that platform yet.
func EffectiveFeatures(engine, platform string) EngineFeatures {
	return Features(engine).And(PlatformFeatures(platform))
}

// PlatformHas reports whether feature (Feature* in engine.go) works for
// engine on platform.
func PlatformHas(engine, platform, feature string) bool {
	return EffectiveFeatures(engine, platform).Has(feature)
}

// PlatformUnavailable is the plain-language reason a feature is refused on
// a platform ("" when it is available there): what the control plane and
// the agent say when a person asks for it.
func PlatformUnavailable(platform, feature string) string {
	if PlatformFeatures(platform).Has(feature) {
		return ""
	}
	return "this isn't available on Windows servers yet (Rowsafe on Windows is a preview: monitoring, health fixes and Databases & users work today)"
}
