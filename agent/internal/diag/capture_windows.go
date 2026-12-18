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
	smCXScreen        = 0
	smCYScreen        = 1
	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
	srcCopy           = 0x00CC0020
	captureBlt        = 0x40000000
	biRGB             = 0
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
	procSelectObject := gdi32.NewProc("SelectObject")
	procDeleteObject := gdi32.NewProc("DeleteObject")
	procBitBlt := gdi32.NewProc("BitBlt")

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
		// Use the VIRTUAL screen rect so secondary monitors (and negative coordinates
		// left/above the primary) are included; SM_CXSCREEN only covers the primary.
		vx, _, _ := procGetSystemMetrics.Call(uintptr(smXVirtualScreen))
		vy, _, _ := procGetSystemMetrics.Call(uintptr(smYVirtualScreen))
		cx, _, _ := procGetSystemMetrics.Call(uintptr(smCXVirtualScreen))
		cy, _, _ := procGetSystemMetrics.Call(uintptr(smCYVirtualScreen))
		srcX, srcY = int32(vx), int32(vy)
		width, height = int32(cx), int32(cy)
		if width <= 0 || height <= 0 {
			// Fall back to the primary monitor when the virtual metrics are unavailable.
			cx, _, _ = procGetSystemMetrics.Call(uintptr(smCXScreen))
			cy, _, _ = procGetSystemMetrics.Call(uintptr(smCYScreen))
			srcX, srcY = 0, 0
			width, height = int32(cx), int32(cy)
		}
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

	// Use CreateDIBSection instead of CreateCompatibleBitmap + GetDIBits.
	// GetDIBits fails silently (returns 0 with errno "success") on real desktops for the
	// compatible-bitmap path — verified empirically on Win10 22H2. A DIB section hands back
	// a directly readable pointer to the bitmap bits, so no readback call is involved at all.
	var bi bitmapInfo
	bi.BmiHeader = bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bi.BmiHeader)),
		BiWidth:       width,
		BiHeight:      -height, // top-down DIB: row 0 is the top of the screen
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: biRGB,
	}

	procCreateDIBSection := gdi32.NewProc("CreateDIBSection")
	var bitsPtr uintptr
	hBitmap, _, _ := procCreateDIBSection.Call(
		hdcScreen,
		uintptr(unsafe.Pointer(&bi)),
		0, // DIB_RGB_COLORS
		uintptr(unsafe.Pointer(&bitsPtr)),
		0,
		0,
	)
	if hBitmap == 0 || bitsPtr == 0 {
		return nil, errors.New("capture_screen_failed: CreateDIBSection failed")
	}
	defer procDeleteObject.Call(hBitmap)

	oldObj, _, _ := procSelectObject.Call(hdcMem, hBitmap)
	if oldObj == 0 {
		return nil, errors.New("capture_screen_failed: SelectObject failed")
	}

	ret, _, _ := procBitBlt.Call(
		hdcMem,
		0, 0,
		uintptr(width), uintptr(height),
		hdcScreen,
		uintptr(srcX), uintptr(srcY),
		uintptr(srcCopy|captureBlt),
	)
	// Restore the previous object BEFORE touching the DIB bits: the documentation for
	// GDI bitmap access requires the bitmap not to be selected into any DC.
	_, _, _ = procSelectObject.Call(hdcMem, oldObj)
	if ret == 0 {
		return nil, errors.New("capture_screen_failed: BitBlt failed")
	}

	// Copy the DIB bits into the RGBA image, converting BGRA → RGBA with opaque alpha.
	rgba := image.NewRGBA(image.Rect(0, 0, int(width), int(height)))
	copyDIBToRGBA(rgba, bitsPtr, int(width)*int(height))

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

// copyDIBToRGBA copies a 32-bit top-down DIB section's BGRA pixels into an RGBA image.
// The DIB pointer originates from CreateDIBSection and stays valid until the bitmap is
// deleted by the caller's deferred DeleteObject, so the conversion is safe here.
//
//go:nocheckptr
func copyDIBToRGBA(dst *image.RGBA, bitsPtr uintptr, totalPixels int) {
	const pixelSize = 4
	base := unsafe.Pointer(bitsPtr)
	for i := 0; i < totalPixels; i++ {
		dstOff := i * pixelSize
		srcOff := uintptr(dstOff)
		dst.Pix[dstOff+0] = *(*byte)(unsafe.Add(base, srcOff+2)) // R
		dst.Pix[dstOff+1] = *(*byte)(unsafe.Add(base, srcOff+1)) // G
		dst.Pix[dstOff+2] = *(*byte)(unsafe.Add(base, srcOff+0)) // B
		dst.Pix[dstOff+3] = 255                                  // A
	}
}
