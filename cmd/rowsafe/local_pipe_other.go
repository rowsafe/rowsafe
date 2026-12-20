//go:build !windows

package main

import "fmt"

// localPipeControl: named pipes are Windows only.
func localPipeControl(name string, explicit bool) (string, error) {
	if explicit {
		return "", fmt.Errorf("ROWSAFE_URL npipe://%s only works on Windows", name)
	}
	return "", nil
}
