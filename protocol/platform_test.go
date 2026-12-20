package protocol

import (
	"reflect"
	"strings"
	"testing"
)

func TestPlatformOS(t *testing.T) {
	for in, want := range map[string]string{"": "", "linux/amd64": "linux", "Windows/ARM64": "windows", " darwin/arm64 ": "darwin", "windows": "windows"} {
		if got := PlatformOS(in); got != want {
			t.Errorf("PlatformOS(%q) = %q, want %q", in, got, want)
		}
	}
	if !IsWindows("windows/amd64") || IsWindows("linux/amd64") || IsWindows("") {
		t.Error("IsWindows")
	}
}

// Linux, macOS and an agent too old to report its platform limit nothing.
func TestPlatformFeaturesLinux(t *testing.T) {
	typ := reflect.TypeOf(EngineFeatures{})
	for _, p := range []string{"", "linux/amd64", "linux/arm64", "darwin/arm64"} {
		f := reflect.ValueOf(PlatformFeatures(p))
		for i := range typ.NumField() {
			if !f.Field(i).Bool() {
				t.Errorf("%q masks %s", p, typ.Field(i).Name)
			}
		}
		if EffectiveFeatures("", p) != Features("") || EffectiveFeatures(EngineMySQL, p) != Features(EngineMySQL) {
			t.Errorf("%q changes an engine's features", p)
		}
	}
}

func TestPlatformFeaturesWindows(t *testing.T) {
	for _, p := range []string{"windows/amd64", "windows/arm64"} {
		want := EngineFeatures{Backups: true, PointInTime: true, Proof: true, RewindCopy: true, Marks: true,
			Monitoring: true, Fixes: true, DBAdmin: true, Security: true, IndexAdvice: true, Recommendations: true, Logs: true}
		if got := PlatformFeatures(p); got != want {
			t.Errorf("%s: %+v", p, got)
		}
		if got := EffectiveFeatures("", p); got != want {
			t.Errorf("PostgreSQL on %s: %+v", p, got)
		}
		for _, f := range []string{FeatureRewindInPlace, FeatureRewindRows, FeatureRestart, FeatureStandby, FeatureUpdates, FeaturePooling, FeatureFiles} {
			if PlatformHas("", p, f) {
				t.Errorf("%s has %s", p, f)
			}
			if r := PlatformUnavailable(p, f); !strings.Contains(r, "Windows") {
				t.Errorf("reason for %s: %q", f, r)
			}
		}
		for _, f := range []string{FeatureBackups, FeaturePointInTime, FeatureProof, FeatureRewindCopy, FeatureMarks, FeatureMonitoring, FeatureFixes, FeatureDBAdmin} {
			if !PlatformHas("", p, f) || PlatformUnavailable(p, f) != "" {
				t.Errorf("%s lacks %s", p, f)
			}
		}
	}
	// An engine that lacks a feature lacks it on Windows too.
	if EffectiveFeatures("oracle", "windows/amd64") != (EngineFeatures{}) {
		t.Error("unknown engine on Windows")
	}
	var noFix EngineFeatures
	noFix.Monitoring = true
	if (noFix.And(PlatformFeatures("windows/amd64"))) != noFix {
		t.Error("And")
	}
}

// And and the all-on mask rely on every field being a bool.
func TestEngineFeaturesAllBool(t *testing.T) {
	typ := reflect.TypeOf(EngineFeatures{})
	for i := range typ.NumField() {
		if typ.Field(i).Type.Kind() != reflect.Bool {
			t.Errorf("%s is not a bool: PlatformFeatures and And need updating", typ.Field(i).Name)
		}
	}
}
