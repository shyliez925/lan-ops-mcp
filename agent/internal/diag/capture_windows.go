//go:build windows

package diag

import (
	"errors"
	"fmt"
	"image"
	"syscall"
	"unsafe"
)

const (
	smCXScreen   = 0
	smCYScreen   = 1
	srcCopy      = 0x00CC0020
	captureBlt   = 0x40000000
	biRGB        = 0
	dibRGBColors = 0
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	BmiHeader bitmapInfoHeader
	BmiColors [1]uint32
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

// CaptureScreen captures the active foreground window or full desktop on Windows via user32.dll + gdi32.dll,
// automatically redacts sensitive password/security windows, scales down to max_width, and returns a base64 JPEG.
func (i *Inspector) CaptureScreen(p CaptureScreenParams) (*CaptureScreenResult, error) {
	if isSession0() {
		return nil, errors.New("interactive_session_required: agent is running in Session 0 without an interactive desktop")
	}

	mode, maxWidth, quality := normalizeCaptureParams(p)

	user32 := syscall.NewLazyDLL("user32.dll")
	gdi32 := syscall.NewLazyDLL("gdi32.dll")

	procGetForegroundWindow := user32.NewProc("GetForegroundWindow")
	procGetDesktopWindow := user32.NewProc("GetDesktopWindow")
	procGetWindowTextW := user32.NewProc("GetWindowTextW")
	procGetWindowRect := user32.NewProc("GetWindowRect")
	procGetSystemMetrics := user32.NewProc("GetSystemMetrics")
	procGetDC := user32.NewProc("GetDC")
	procReleaseDC := user32.NewProc("ReleaseDC")

	procCreateCompatibleDC := gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC := gdi32.NewProc("DeleteDC")
	procCreateCompatibleBitmap := gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject := gdi32.NewProc("SelectObject")
	procDeleteObject := gdi32.NewProc("DeleteObject")
	procBitBlt := gdi32.NewProc("BitBlt")
	procGetDIBits := gdi32.NewProc("GetDIBits")

	fgHwnd, _, _ := procGetForegroundWindow.Call()
	title := ""
	if fgHwnd != 0 {
		buf := make([]uint16, 256)
		n, _, _ := procGetWindowTextW.Call(fgHwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 {
			title = syscall.UTF16ToString(buf[:n])
		}
	}

	var srcX, srcY, width, height int32
	if mode == "full_screen" {
		cx, _, _ := procGetSystemMetrics.Call(uintptr(smCXScreen))
		cy, _, _ := procGetSystemMetrics.Call(uintptr(smCYScreen))
		width = int32(cx)
		height = int32(cy)
		if width <= 0 || height <= 0 {
			deskHwnd, _, _ := procGetDesktopWindow.Call()
			var wr winRect
			if r, _, _ := procGetWindowRect.Call(deskHwnd, uintptr(unsafe.Pointer(&wr))); r != 0 {
				srcX, srcY = wr.Left, wr.Top
				width = wr.Right - wr.Left
				height = wr.Bottom - wr.Top
			}
		}
	} else {
		targetHwnd := fgHwnd
		if targetHwnd == 0 {
			targetHwnd, _, _ = procGetDesktopWindow.Call()
		}
		if targetHwnd == 0 {
			return nil, errors.New("capture_screen_failed: no window handle available")
		}
		var wr winRect
		if r, _, _ := procGetWindowRect.Call(targetHwnd, uintptr(unsafe.Pointer(&wr))); r == 0 {
			return nil, errors.New("capture_screen_failed: GetWindowRect failed")
		}
		srcX, srcY = wr.Left, wr.Top
		width = wr.Right - wr.Left
		height = wr.Bottom - wr.Top
	}

	if width <= 0 || height <= 0 {
		return nil, fmt.Errorf("capture_screen_failed: invalid capture dimensions %dx%d", width, height)
	}

	// Automatically redact sensitive password manager / OS security windows.
	if IsSensitiveWindowTitle(title) {
		blackImg := resizeRGBA(blackoutRGBA(int(width), int(height)), maxWidth)
		b64, err := encodeJPEGToBase64(blackImg, quality)
		if err != nil {
			return nil, err
		}
		return &CaptureScreenResult{
			MimeType:       "image/jpeg",
			Width:          blackImg.Bounds().Dx(),
			Height:         blackImg.Bounds().Dy(),
			WindowTitle:    title,
			RedactedWindow: true,
			ImageBase64:    b64,
		}, nil
	}

	hdcScreen, _, _ := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil, errors.New("capture_screen_failed: GetDC(0) returned null")
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, _ := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil, errors.New("capture_screen_failed: CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(hdcMem)

	hBitmap, _, _ := procCreateCompatibleBitmap.Call(hdcScreen, uintptr(width), uintptr(height))
	if hBitmap == 0 {
		return nil, errors.New("capture_screen_failed: CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(hBitmap)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hBitmap)
	if oldObj == 0 {
		return nil, errors.New("capture_screen_failed: SelectObject failed")
	}
	defer procSelectObject.Call(hdcMem, oldObj)

	ret, _, _ := procBitBlt.Call(
		hdcMem,
		0, 0,
		uintptr(width), uintptr(height),
		hdcScreen,
		uintptr(srcX), uintptr(srcY),
		uintptr(srcCopy|captureBlt),
	)
	if ret == 0 {
		return nil, errors.New("capture_screen_failed: BitBlt failed")
	}

	var bi bitmapInfo
	bi.BmiHeader = bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bi.BmiHeader)),
		BiWidth:       width,
		BiHeight:      -height, // top-down DIB
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: biRGB,
	}

	pixelBytes := make([]byte, int(width)*int(height)*4)
	lines, _, _ := procGetDIBits.Call(
		hdcMem,
		hBitmap,
		0,
		uintptr(height),
		uintptr(unsafe.Pointer(&pixelBytes[0])),
		uintptr(unsafe.Pointer(&bi)),
		uintptr(dibRGBColors),
	)
	if lines == 0 {
		return nil, errors.New("capture_screen_failed: GetDIBits failed")
	}

	rgba := image.NewRGBA(image.Rect(0, 0, int(width), int(height)))
	for off := 0; off < len(pixelBytes); off += 4 {
		// Windows DIB 32-bit is BGRA; convert to RGBA with opaque alpha.
		rgba.Pix[off+0] = pixelBytes[off+2] // R
		rgba.Pix[off+1] = pixelBytes[off+1] // G
		rgba.Pix[off+2] = pixelBytes[off+0] // B
		rgba.Pix[off+3] = 255               // A
	}

	scaled := resizeRGBA(rgba, maxWidth)
	b64, err := encodeJPEGToBase64(scaled, quality)
	if err != nil {
		return nil, err
	}

	return &CaptureScreenResult{
		MimeType:       "image/jpeg",
		Width:          scaled.Bounds().Dx(),
		Height:         scaled.Bounds().Dy(),
		WindowTitle:    title,
		RedactedWindow: false,
		ImageBase64:    b64,
	}, nil
}
