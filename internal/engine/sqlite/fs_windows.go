package sqlite

import "github.com/rowsafe/rowsafe/internal/sysx"

// networkFS: SQLite on Windows isn't supported by the agent; "" (local).
func networkFS(string) string { return "" }

func diskSpace(dir string) (total, free int64, err error) {
	u, err := sysx.DiskUsage(dir)
	if err != nil {
		return 0, 0, err
	}
	return int64(u.Total), int64(u.Avail), nil
}
