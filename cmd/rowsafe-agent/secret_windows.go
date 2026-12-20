package main

import (
	"bufio"
	"os"
	"strings"

	"golang.org/x/term"
)

// readSecretLine reads one line from stdin; when stdin is a console, the
// typed characters aren't shown.
func readSecretLine() string {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		os.Stderr.WriteString("\n")
		if err == nil {
			return strings.TrimRight(string(b), "\r\n")
		}
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(strings.TrimPrefix(line, utf8BOM), "\r\n")
}
