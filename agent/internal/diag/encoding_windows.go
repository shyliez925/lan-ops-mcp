//go:build windows

package diag

import (
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

const cpOEM = 1 // CP_OEMCP: the console's active OEM codepage (cp936/GBK on ZH-CN)

var (
	kernel32DLL             = syscall.NewLazyDLL("kernel32.dll")
	procMultiByteToWideChar = kernel32DLL.NewProc("MultiByteToWideChar")
)

// decodeOEMBytes converts console-codepage bytes to UTF-8.
// Already-valid UTF-8 passes through unchanged so UTF-8-emitting tools are not mangled.
func decodeOEMBytes(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	if len(raw) == 0 {
		return ""
	}
	// First call sizes the wide-char buffer.
	n, _, _ := procMultiByteToWideChar.Call(
		uintptr(cpOEM), 0,
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)),
		0, 0,
	)
	if n == 0 {
		return string(raw)
	}
	wide := make([]uint16, n)
	procMultiByteToWideChar.Call(
		uintptr(cpOEM), 0,
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wide[0])), uintptr(n),
	)
	return string(utf16.Decode(wide))
}
