//go:build !windows

package pglog

import "os"

// openLog opens a log file for reading.
func openLog(path string) (*os.File, error) { return os.Open(path) }
