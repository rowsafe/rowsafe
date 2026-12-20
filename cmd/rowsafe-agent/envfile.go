package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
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
	// PowerShell can put a byte order mark in front of what it pipes in.
	line = strings.TrimRight(strings.TrimPrefix(line, utf8BOM), "\r\n")
	if line == "" {
		return nil, errors.New("nothing on standard input")
	}
	return []byte(line), nil
}

// utf8BOM is the UTF-8 byte order mark.
const utf8BOM = "\ufeff"

// generatePassphrase is n random letters and digits.
func generatePassphrase(n int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	for i := range out {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[k.Int64()]
	}
	return string(out), nil
}
