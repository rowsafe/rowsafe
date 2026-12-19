package agent

import "strings"

// exeSuffix ends executable file names.
const exeSuffix = ".exe"

// inPlaceUpdates: Windows replaces the binary itself (update_inplace.go).
const inPlaceUpdates = true

// samePath compares two paths the way Windows does (case-insensitively).
func samePath(a, b string) bool { return strings.EqualFold(a, b) }
