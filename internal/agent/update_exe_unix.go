//go:build !windows

package agent

// exeSuffix ends executable file names.
const exeSuffix = ""

// inPlaceUpdates: Linux and macOS switch a symbolic link (update.go).
const inPlaceUpdates = false

// samePath compares two cleaned absolute paths.
func samePath(a, b string) bool { return a == b }
