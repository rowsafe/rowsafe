//go:build !windows

package protocol

import (
	"context"
	"errors"
	"net"
)

// DialLocalPipe: named pipes are Windows only.
func DialLocalPipe(context.Context, string) (net.Conn, error) {
	return nil, errors.New("npipe:// control-plane URLs only work on Windows")
}
