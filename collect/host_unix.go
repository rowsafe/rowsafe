//go:build !windows

package collect

// platformMetrics: /proc has them all (hostCollector.collect).
func (h *hostCollector) platformMetrics(map[string]float64) {}

func rootDir() string { return "/" }
