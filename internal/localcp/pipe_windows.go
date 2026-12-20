package localcp

import (
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"

	"github.com/rowsafe/rowsafe/protocol"
)

// ListenPipe listens on the named pipe \\.\pipe\NAME (Windows), open only to
// SYSTEM, Administrators and the agent's service (protocol.LocalPipeSDDL).
// It fails when the pipe exists already: someone else made it first.
func ListenPipe(name string) (net.Listener, error) {
	l, err := winio.ListenPipe(protocol.PipePath(name), &winio.PipeConfig{
		SecurityDescriptor: protocol.LocalPipeSDDL(),
		InputBufferSize:    64 << 10,
		OutputBufferSize:   64 << 10,
	})
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", protocol.PipePath(name), err)
	}
	return l, nil
}
