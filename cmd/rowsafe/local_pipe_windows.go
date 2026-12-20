package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

// localPipeControl is localControl on Windows: the agent's named pipe
// (npipe://NAME), when the agent runs here without an account. explicit:
// ROWSAFE_URL named it, so it not answering is an error.
func localPipeControl(name string, explicit bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := protocol.DialLocalPipe(ctx, name)
	switch {
	case err == nil:
		c.Close()
		return "npipe://" + name, nil
	case errors.Is(err, protocol.ErrPipeAccess):
		return "", err
	case !explicit:
		return "", nil // no agent without an account here (ERROR_FILE_NOT_FOUND), or not answering
	}
	return "", fmt.Errorf("ROWSAFE_URL npipe://%s: the agent isn't answering there (check it with: rowsafe-agent.exe service status): %w", name, err)
}
