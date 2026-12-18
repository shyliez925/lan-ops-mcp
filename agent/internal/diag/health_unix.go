//go:build !windows

package diag

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func readMemoryInfo() MemoryInfo {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return MemoryInfo{}
	}
	defer f.Close()

	var totalKB, availKB, freeKB uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		case "MemFree:":
			freeKB = val
		}
	}
	if availKB == 0 {
		availKB = freeKB
	}
	totalMB := totalKB / 1024
	freeMB := availKB / 1024
	var usedMB uint64
	if totalMB >= freeMB {
		usedMB = totalMB - freeMB
	}
	return MemoryInfo{
		TotalMB: totalMB,
		FreeMB:  freeMB,
		UsedMB:  usedMB,
	}
}

func readDisksInfo() []DiskInfo {
	return []DiskInfo{readDiskInfo()}
}

func readDiskInfo() DiskInfo {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return DiskInfo{Path: "/"}
	}
	bsize := uint64(st.Bsize)
	totalBytes := st.Blocks * bsize
	freeBytes := st.Bavail * bsize
	var usedBytes uint64
	if totalBytes >= freeBytes {
		usedBytes = totalBytes - freeBytes
	}
	const gb = 1024.0 * 1024.0 * 1024.0
	return DiskInfo{
		Path:    "/",
		TotalGB: round2(float64(totalBytes) / gb),
		FreeGB:  round2(float64(freeBytes) / gb),
		UsedGB:  round2(float64(usedBytes) / gb),
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
