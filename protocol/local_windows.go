package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// ErrPipeAccess: the named pipe refused this process (not elevated).
var ErrPipeAccess = errors.New("Rowsafe's agent on this server only answers administrators: run this in a PowerShell or Command Prompt opened with Run as administrator")

// DialLocalPipe connects to the agent's named pipe, and only to one that
// SYSTEM, Administrators or the agent's service created: a pipe of the
// same name made first by another account is refused.
func DialLocalPipe(ctx context.Context, name string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, PipePath(name))
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, ErrPipeAccess
	}
	if err != nil {
		return nil, err
	}
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		c.Close()
		return nil, errors.New("can't check who owns the agent's named pipe")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("checking who owns the agent's named pipe: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !TrustedPipeOwner(owner.String()) {
		c.Close()
		who := "unknown"
		if owner != nil {
			who = owner.String()
		}
		return nil, fmt.Errorf("the named pipe %s isn't Rowsafe's agent (owned by %s); not connecting", PipePath(name), who)
	}
	return c, nil
}
