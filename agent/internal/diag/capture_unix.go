//go:build !windows

package diag

import (
	"image"
	"image/color"
	"runtime"
	"strings"
)

const (
	unixDiagImageWidth  = 320
	unixDiagImageHeight = 180
)

// CaptureScreen generates a valid 320x180 diagnostic JPEG image on non-Windows platforms
// for end-to-end integration testing and MCP ImageContent validation.
func (i *Inspector) CaptureScreen(p CaptureScreenParams) (*CaptureScreenResult, error) {
	mode, maxWidth, quality := normalizeCaptureParams(p)

	title := strings.TrimSpace(p.WindowTitleHint)
	if title == "" {
		title = strings.TrimSpace(p.TargetHint)
	}
	if title == "" {
		title = runtime.GOOS + "-" + mode + "-diagnostic"
	}

	var img *image.RGBA
	redacted := IsSensitiveWindowTitle(title)
	if redacted {
		img = blackoutRGBA(unixDiagImageWidth, unixDiagImageHeight)
	} else {
		img = generateUnixDiagnosticImage(unixDiagImageWidth, unixDiagImageHeight)
	}

	scaled := resizeRGBA(img, maxWidth)
	b64, err := encodeJPEGToBase64(scaled, quality)
	if err != nil {
		return nil, err
	}

	return &CaptureScreenResult{
		MimeType:       "image/jpeg",
		Width:          scaled.Bounds().Dx(),
		Height:         scaled.Bounds().Dy(),
		WindowTitle:    title,
		RedactedWindow: redacted,
		ImageBase64:    b64,
	}, nil
}

func generateUnixDiagnosticImage(width, height int) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	bg := color.RGBA{R: 24, G: 32, B: 46, A: 255}
	header := color.RGBA{R: 38, G: 98, B: 217, A: 255}
	grid := color.RGBA{R: 42, G: 54, B: 74, A: 255}
	accent := color.RGBA{R: 34, G: 197, B: 94, A: 255}

	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			switch {
			case y < 28:
				img.SetRGBA(x, y, header)
			case x%32 == 0 || y%32 == 0:
				img.SetRGBA(x, y, grid)
			default:
				img.SetRGBA(x, y, bg)
			}
		}
	}
	// Draw a small status indicator block in the top-left header
	for y := 8; y < 20 && y < height; y++ {
		for x := 10; x < 22 && x < width; x++ {
			img.SetRGBA(x, y, accent)
		}
	}
	return img
}
