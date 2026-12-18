//go:build windows

package diag

import (
	"fmt"
	"math"
	"syscall"
	"unsafe"
)

const driveFixed = 3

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

// readDisksInfo enumerates all fixed logical drives (DRIVE_FIXED) on Windows.
func readDisksInfo() []DiskInfo {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getLogicalDrives := kernel32.NewProc("GetLogicalDrives")
	getDriveType := kernel32.NewProc("GetDriveTypeW")
	getDiskFreeSpace := kernel32.NewProc("GetDiskFreeSpaceExW")

	mask, _, _ := getLogicalDrives.Call()
	if mask == 0 {
		return nil
	}

	var disks []DiskInfo
	const gb = 1024.0 * 1024.0 * 1024.0

	for i := 0; i < 26; i++ {
		if (mask & (1 << uint(i))) == 0 {
			continue
		}
		drivePath := fmt.Sprintf(`%c:\`, 'A'+i)
		pathPtr, err := syscall.UTF16PtrFromString(drivePath)
		if err != nil {
			continue
		}
		dtype, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(pathPtr)))
		if dtype != driveFixed {
			continue
		}
		var freeBytesAvail, totalBytes, totalFreeBytes uint64
		ret, _, _ := getDiskFreeSpace.Call(
			uintptr(unsafe.Pointer(pathPtr)),
			uintptr(unsafe.Pointer(&freeBytesAvail)),
			uintptr(unsafe.Pointer(&totalBytes)),
			uintptr(unsafe.Pointer(&totalFreeBytes)),
		)
		if ret == 0 {
			continue
		}
		var usedBytes uint64
		if totalBytes >= freeBytesAvail {
			usedBytes = totalBytes - freeBytesAvail
		}
		disks = append(disks, DiskInfo{
			Path:    drivePath,
			TotalGB: round2(float64(totalBytes) / gb),
			FreeGB:  round2(float64(freeBytesAvail) / gb),
			UsedGB:  round2(float64(usedBytes) / gb),
		})
	}
	return disks
}

func readDiskInfo() DiskInfo {
	disks := readDisksInfo()
	if len(disks) == 0 {
		return DiskInfo{Path: `C:\`}
	}
	for _, d := range disks {
		if d.Path == `C:\` {
			return d
		}
	}
	return disks[0]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
