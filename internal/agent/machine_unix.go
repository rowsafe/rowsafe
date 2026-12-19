//go:build !windows

package agent

// platformMachineID: /etc/machine-id is read directly (machine.go).
func platformMachineID() string { return "" }
