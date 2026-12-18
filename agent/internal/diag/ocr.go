package diag

import "errors"

// CaptureOCRParams defines input for capture_error_window_ocr.
// Secondary confirmation MUST come from local endpoint control (/api/ocr/confirm), never from RPC params.
type CaptureOCRParams struct {
	UploadToHub bool   `json:"upload_to_hub,omitempty"`
	TargetHint  string `json:"target_hint,omitempty"`
}

// WindowRect describes window bounds in screen coordinates.
type WindowRect struct {
	Left   int32 `json:"left"`
	Top    int32 `json:"top"`
	Right  int32 `json:"right"`
	Bottom int32 `json:"bottom"`
}

// CaptureOCRResult defines output for capture_error_window_ocr.
type CaptureOCRResult struct {
	Supported          bool       `json:"supported"`
	Platform           string     `json:"platform"`
	Confirmed          bool       `json:"confirmed"`
	WindowTitle        string     `json:"window_title"`
	Rect               WindowRect `json:"rect"`
	CaptureReady       bool       `json:"capture_ready"`
	OCRRelayEndpoint   string     `json:"ocr_relay_endpoint"`
	ImageFormat        string     `json:"image_format"`
	ImageBase64        string     `json:"image_base64,omitempty"`
	OCRTextPlaceholder string     `json:"ocr_text_placeholder,omitempty"`
	Note               string     `json:"note,omitempty"`
}

var errSecondaryConfirmationRequired = errors.New("secondary_confirmation_required: employee must confirm window capture on endpoint")

// hasLocalOCRConfirmation checks (without consuming) whether the local employee confirmed OCR capture.
func (i *Inspector) hasLocalOCRConfirmation() error {
	if i.sessions == nil || !i.sessions.HasOCRConfirmation() {
		return errSecondaryConfirmationRequired
	}
	return nil
}

// consumeLocalOCRConfirmation atomically consumes the one-time local OCR confirmation flag.
// Must only be called after all preflight checks pass and capture is actually executed.
func (i *Inspector) consumeLocalOCRConfirmation() error {
	if i.sessions == nil || !i.sessions.ConsumeOCRConfirmation() {
		return errSecondaryConfirmationRequired
	}
	return nil
}
