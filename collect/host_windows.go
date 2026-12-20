package collect

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows has no /proc: CPU use comes from GetSystemTimes and memory from
// GlobalMemoryStatusEx (kernel32). There is no load average on Windows,
// and swap isn't reported: the page file's numbers are commit charge, not
// memory moved to disk.

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

// memoryStatusEx is MEMORYSTATUSEX.
type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

func filetimeTicks(ft windows.Filetime) float64 {
	return float64(uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime))
}

func (h *hostCollector) platformMetrics(out map[string]float64) {
	out[HCPUCount] = float64(runtime.NumCPU())
	var idle, kernel, user windows.Filetime
	if r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); r != 0 {
		// Kernel time includes idle time.
		cur := cpuTimes{total: filetimeTicks(kernel) + filetimeTicks(user), idle: filetimeTicks(idle)}
		if p := h.prevCPU; p != nil && cur.total > p.total && cur.idle >= p.idle {
			busy := (cur.total - p.total) - (cur.idle - p.idle)
			out[HCPUPct] = clampPct(100 * busy / (cur.total - p.total))
		}
		h.prevCPU = &cur
	}
	m := memoryStatusEx{length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r != 0 && m.totalPhys > 0 {
		out[HMemTotal] = float64(m.totalPhys)
		out[HMemAvailable] = float64(m.availPhys)
		out[HMemUsedPct] = clampPct(100 * (1 - float64(m.availPhys)/float64(m.totalPhys)))
	}
}

func rootDir() string {
	if d := os.Getenv("SystemDrive"); d != "" {
		return d + `\`
	}
	return `C:\`
}
