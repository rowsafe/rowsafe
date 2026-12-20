//go:build !windows

package winpg

// Discover finds nothing outside Windows.
func Discover() ([]Installation, []string) { return nil, nil }

// ServiceState is unknown outside Windows.
func ServiceState(string) string { return StateUnknown }
