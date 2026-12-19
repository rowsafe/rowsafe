package main

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"github.com/rowsafe/rowsafe/internal/permissions"
)

// applyEnvFile sets the ROWSAFE_* variables of an agent.env file that the
// environment doesn't set already (Windows, where no service manager
// reads the file: platform_windows.go). Secrets aren't kept there: they
// are in the secret store. It returns how many it set.
func applyEnvFile(data []byte, lookup func(string) (string, bool), setenv func(string, string) error) int {
	n := 0
	for k, v := range permissions.ParseEnvFile(data) {
		if !strings.HasPrefix(k, "ROWSAFE_") {
			continue
		}
		if _, ok := lookup(k); ok {
			continue
		}
		if setenv(k, v) == nil {
			n++
		}
	}
	return n
}

// readSecretStdin reads one line (a typed or piped secret), without its
// line ending.
func readSecretStdin(r io.Reader) ([]byte, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(r, 8192), 8192).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("nothing on standard input")
	}
	return []byte(line), nil
}
