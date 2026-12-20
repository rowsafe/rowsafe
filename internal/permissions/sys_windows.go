package permissions

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
)

// Root's permissions helper is Linux-only: on Windows the agent runs as a
// Windows service and refuses the tasks that need it.

const (
	oNoFollow = 0
	oNonBlock = 0
)

var errWindows = errors.New("changing this server's permissions from the dashboard isn't available on Windows yet")

func ownerOf(fs.FileInfo) (int, bool) { return 0, false }

func runAs(*exec.Cmd, uint32, uint32) error { return errWindows }

func lockExclusive(*os.File) error { return errWindows }
