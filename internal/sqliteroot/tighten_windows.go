package sqliteroot

import "errors"

// Closing SQLite files to other users is a Unix file mode change; on
// Windows the agent doesn't offer it (files there are protected by ACLs).

type opener struct{}

func scanOpeners() []opener { return nil }

func tightenOne(string, string, func() []opener) (before, after uint32, err error) {
	return 0, 0, errors.New("closing SQLite files to other users isn't available on Windows")
}
