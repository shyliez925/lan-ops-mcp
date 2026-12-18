package diag

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"strings"
)

// errLocalCaptureConfirmationRequired is returned when the employee has not pressed the
// local "确认单次窗口截屏" button for this capture (local-consent mode only).
var errLocalCaptureConfirmationRequired = errors.New(
	"secondary_confirmation_required: employee must confirm the screen capture on the local page")

// consumeLocalOCRConfirmation atomically consumes the one-time local capture confirmation.
func (i *Inspector) consumeLocalOCRConfirmation() error {
	if i.sessions == nil || !i.sessions.ConsumeOCRConfirmation() {
		return errLocalCaptureConfirmationRequired
	}
	return nil
}

const (
	DefaultCaptureMode     = "active_window"
	DefaultCaptureMaxWidth = 1920
	MinCaptureMaxWidth     = 64
	MaxCaptureMaxWidth     = 3840
	DefaultCaptureQuality  = 80
	MinCaptureQuality      = 10
	MaxCaptureQuality      = 100
)

// CaptureScreenParams defines input for `capture_screen` (and legacy alias `capture_error_window_ocr`).
type CaptureScreenParams struct {
	Mode            string `json:"mode,omitempty"`              // "active_window" | "full_screen"
	MaxWidth        int    `json:"max_width,omitempty"`         // default 1920
	Quality         int    `json:"quality,omitempty"`           // default 80 (10-100)
	TargetHint      string `json:"target_hint,omitempty"`       // optional legacy hint
	WindowTitleHint string `json:"window_title_hint,omitempty"` // optional legacy hint
}

// CaptureScreenResult defines JPEG image output returned to Hub for visual diagnostics.
type CaptureScreenResult struct {
	MimeType       string `json:"mime_type"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	WindowTitle    string `json:"window_title"`
	RedactedWindow bool   `json:"redacted_window"`
	ImageBase64    string `json:"image_base64"`
}

var sensitiveWindowTitleKeywords = []string{
	"keepass",
	"1password",
	"bitwarden",
	"lastpass",
	"dashlane",
	"enpass",
	"windows 安全中心",
	"windows security",
	"credential manager",
	"凭据管理器",
	"keychain",
	"authenticator",
}

func normalizeCaptureParams(p CaptureScreenParams) (mode string, maxWidth int, quality int) {
	mode = strings.ToLower(strings.TrimSpace(p.Mode))
	if mode != "full_screen" && mode != "active_window" {
		mode = DefaultCaptureMode
	}

	maxWidth = p.MaxWidth
	if maxWidth <= 0 {
		maxWidth = DefaultCaptureMaxWidth
	}
	if maxWidth < MinCaptureMaxWidth {
		maxWidth = MinCaptureMaxWidth
	}
	if maxWidth > MaxCaptureMaxWidth {
		maxWidth = MaxCaptureMaxWidth
	}

	quality = p.Quality
	if quality <= 0 {
		quality = DefaultCaptureQuality
	}
	if quality < MinCaptureQuality {
		quality = MinCaptureQuality
	}
	if quality > MaxCaptureQuality {
		quality = MaxCaptureQuality
	}
	return mode, maxWidth, quality
}

// IsSensitiveWindowTitle returns true when the window title indicates a password manager
// or OS security / credential window that must be redacted (blacked out).
func IsSensitiveWindowTitle(title string) bool {
	lower := strings.ToLower(strings.TrimSpace(title))
	if lower == "" {
		return false
	}
	for _, kw := range sensitiveWindowTitleKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func blackoutRGBA(width, height int) *image.RGBA {
	if width <= 0 {
		width = 320
	}
	if height <= 0 {
		height = 180
	}
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	black := color.RGBA{R: 0, G: 0, B: 0, A: 255}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetRGBA(x, y, black)
		}
	}
	return img
}

// resizeRGBA scales src proportionally down to maxWidth using bilinear interpolation.
func resizeRGBA(src *image.RGBA, maxWidth int) *image.RGBA {
	if src == nil {
		return nil
	}
	bounds := src.Bounds()
	srcW := bounds.Dx()
	srcH := bounds.Dy()
	if srcW <= 0 || srcH <= 0 || maxWidth <= 0 || srcW <= maxWidth {
		return src
	}

	dstW := maxWidth
	dstH := int(float64(srcH) * float64(dstW) / float64(srcW))
	if dstH < 1 {
		dstH = 1
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	xRatio := float64(srcW-1) / float64(dstW)
	yRatio := float64(srcH-1) / float64(dstH)
	if dstW == 1 {
		xRatio = 0
	}
	if dstH == 1 {
		yRatio = 0
	}

	for y := 0; y < dstH; y++ {
		sy := float64(y) * yRatio
		y0 := int(sy)
		y1 := y0 + 1
		if y1 >= srcH {
			y1 = srcH - 1
		}
		wy := sy - float64(y0)

		for x := 0; x < dstW; x++ {
			sx := float64(x) * xRatio
			x0 := int(sx)
			x1 := x0 + 1
			if x1 >= srcW {
				x1 = srcW - 1
			}
			wx := sx - float64(x0)

			c00 := src.RGBAAt(bounds.Min.X+x0, bounds.Min.Y+y0)
			c10 := src.RGBAAt(bounds.Min.X+x1, bounds.Min.Y+y0)
			c01 := src.RGBAAt(bounds.Min.X+x0, bounds.Min.Y+y1)
			c11 := src.RGBAAt(bounds.Min.X+x1, bounds.Min.Y+y1)

			bilerp := func(v00, v10, v01, v11 uint8) uint8 {
				top := float64(v00)*(1-wx) + float64(v10)*wx
				bot := float64(v01)*(1-wx) + float64(v11)*wx
				val := top*(1-wy) + bot*wy + 0.5
				if val < 0 {
					return 0
				}
				if val > 255 {
					return 255
				}
				return uint8(val)
			}

			dst.SetRGBA(x, y, color.RGBA{
				R: bilerp(c00.R, c10.R, c01.R, c11.R),
				G: bilerp(c00.G, c10.G, c01.G, c11.G),
				B: bilerp(c00.B, c10.B, c01.B, c11.B),
				A: 255,
			})
		}
	}
	return dst
}

func encodeJPEGToBase64(img image.Image, quality int) (string, error) {
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return "", fmt.Errorf("encode jpeg: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
