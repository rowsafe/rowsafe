//go:build !windows

package main

import (
	"context"
	"io"
	"os"

	"github.com/rowsafe/rowsafe/internal/agent"
)

// Linux and macOS: systemd (or Docker) runs the agent with agent.env and
// keeps its output (platform_windows.go: Windows).

const (
	serviceManager   = "systemd"
	defaultSocketDir = "/var/run/postgresql"
	defaultPGUser    = "postgres"
)

func platformInit() {}

func platformCommand(context.Context, string, []string) (int, bool) { return 0, false }

func logOutput(agent.Config) io.Writer { return os.Stderr }
