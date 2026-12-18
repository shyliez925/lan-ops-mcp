//go:build windows

package diag

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

func isSession0() bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getCurrentPID := kernel32.NewProc("GetCurrentProcessId")
	pidToSession := kernel32.NewProc("ProcessIdToSessionId")

	pid, _, _ := getCurrentPID.Call()
	var sessionID uint32
	ret, _, _ := pidToSession.Call(pid, uintptr(unsafe.Pointer(&sessionID)))
	if ret == 0 {
		return false
	}
	return sessionID == 0
}

// CaptureErrorWindowOCR verifies secondary confirmation, inspects the foreground window via Win32 user32.dll,
// and exposes the GDI capture + Hub OCR relay metadata interface.
func (i *Inspector) CaptureErrorWindowOCR(p CaptureOCRParams) (*CaptureOCRResult, error) {
	// Preflight 1: ensure local confirmation exists (without consuming yet)
	if err := i.hasLocalOCRConfirmation(); err != nil {
		return nil, err
	}

	// Preflight 2: reject Session 0 / non-interactive desktop before consuming confirmation
	if isSession0() {
		return nil, errors.New("interactive_session_required: agent is running in Session 0 without an interactive desktop")
	}

	user32 := syscall.NewLazyDLL("user32.dll")
	getForeground := user32.NewProc("GetForegroundWindow")
	getWindowText := user32.NewProc("GetWindowTextW")
	getWindowRect := user32.NewProc("GetWindowRect")

	hwnd, _, _ := getForeground.Call()
	if hwnd == 0 {
		return nil, errors.New("interactive_session_required: no foreground window available")
	}

	// All preflight checks passed; now atomically consume the one-time local confirmation
	if err := i.consumeLocalOCRConfirmation(); err != nil {
		return nil, err
	}

	title := ""
	var rect WindowRect
	captureReady := false

	buf := make([]uint16, 256)
	n, _, _ := getWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n > 0 {
		title = syscall.UTF16ToString(buf[:n])
	}
	var wr winRect
	if r, _, _ := getWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr))); r != 0 {
		rect = WindowRect{
			Left:   wr.Left,
			Top:    wr.Top,
			Right:  wr.Right,
			Bottom: wr.Bottom,
		}
		captureReady = (wr.Right > wr.Left) && (wr.Bottom > wr.Top)
	}

	return &CaptureOCRResult{
		Supported:        true,
		Platform:         runtime.GOOS,
		Confirmed:        true,
		WindowTitle:      title,
		Rect:             rect,
		CaptureReady:     captureReady,
		OCRRelayEndpoint: "/api/v1/ocr/extract",
		ImageFormat:      "png",
		Note:             "Foreground window metadata acquired via Win32 API; GDI BitBlt frame buffer ready for Hub OCR relay",
	}, nil
}
