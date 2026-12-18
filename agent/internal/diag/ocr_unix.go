//go:build !windows

package diag

import "runtime"

// CaptureErrorWindowOCR verifies secondary confirmation and returns structured placeholder metadata on Linux.
func (i *Inspector) CaptureErrorWindowOCR(p CaptureOCRParams) (*CaptureOCRResult, error) {
	if err := i.hasLocalOCRConfirmation(); err != nil {
		return nil, err
	}
	if err := i.consumeLocalOCRConfirmation(); err != nil {
		return nil, err
	}
	return &CaptureOCRResult{
		Supported:          false,
		Platform:           runtime.GOOS,
		Confirmed:          true,
		WindowTitle:        "linux-headless-placeholder",
		Rect:               WindowRect{Left: 0, Top: 0, Right: 1280, Bottom: 720},
		CaptureReady:       false,
		OCRRelayEndpoint:   "/api/v1/ocr/extract",
		ImageFormat:        "png",
		OCRTextPlaceholder: "[placeholder] GDI window capture is only supported on Windows endpoints",
		Note:               "Secondary confirmation verified; returning structured placeholder metadata for integration testing",
	}, nil
}
