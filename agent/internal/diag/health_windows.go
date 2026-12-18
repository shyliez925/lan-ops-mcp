//go:build windows

package diag

import (
	"math"
	"syscall"
	"unsafe"
)

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func readMemoryInfo() MemoryInfo {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GlobalMemoryStatusEx")

	var ms memoryStatusEx
	ms.dwLength = uint32(unsafe.Sizeof(ms))
	ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&ms)))
	if ret == 0 {
		return MemoryInfo{}
	}
	const mb = 1024 * 1024
	totalMB := ms.ullTotalPhys / mb
	freeMB := ms.ullAvailPhys / mb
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

func readDiskInfo() DiskInfo {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetDiskFreeSpaceExW")

	pathPtr, err := syscall.UTF16PtrFromString(`C:\`)
	if err != nil {
		return DiskInfo{Path: `C:\`}
	}
	var freeBytesAvail, totalBytes, totalFreeBytes uint64
	ret, _, _ := proc.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&freeBytesAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFreeBytes)),
	)
	if ret == 0 {
		return DiskInfo{Path: `C:\`}
	}
	var usedBytes uint64
	if totalBytes >= freeBytesAvail {
		usedBytes = totalBytes - freeBytesAvail
	}
	const gb = 1024.0 * 1024.0 * 1024.0
	return DiskInfo{
		Path:    `C:\`,
		TotalGB: round2(float64(totalBytes) / gb),
		FreeGB:  round2(float64(freeBytesAvail) / gb),
		UsedGB:  round2(float64(usedBytes) / gb),
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
