package diag

import "errors"

// CaptureOCRParams defines input for capture_error_window_ocr.
type CaptureOCRParams struct {
	UserConfirmed bool   `json:"user_confirmed"`
	UploadToHub   bool   `json:"upload_to_hub,omitempty"`
	TargetHint    string `json:"target_hint,omitempty"`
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

// checkOCRConfirmation enforces secondary user confirmation before window capture.
func (i *Inspector) checkOCRConfirmation(p CaptureOCRParams) error {
	localConfirmed := false
	if i.sessions != nil {
		localConfirmed = i.sessions.ConsumeOCRConfirmation()
	}
	if !p.UserConfirmed && !localConfirmed {
		return errors.New("secondary_confirmation_required: employee must confirm window capture on endpoint")
	}
	return nil
}
