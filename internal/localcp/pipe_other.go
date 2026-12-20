//go:build !windows

package localcp

import (
	"errors"
	"net"
)

// ListenPipe: named pipes are Windows only.
func ListenPipe(string) (net.Listener, error) {
	return nil, errors.New("named pipes are Windows only: use unix://PATH")
}
