package diag

import (
	"encoding/json"
	"fmt"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

// Inspector executes read-only endpoint diagnostic methods.
type Inspector struct {
	cfg      *config.Config
	sessions *auth.SessionManager
}

// NewInspector creates a new read-only diagnostic Inspector.
func NewInspector(cfg *config.Config, sessions *auth.SessionManager) *Inspector {
	return &Inspector{
		cfg:      cfg,
		sessions: sessions,
	}
}

// CanHandle returns true if the method is a supported read-only diagnostic method.
func (i *Inspector) CanHandle(method string) bool {
	switch method {
	case "get_host_health",
		"check_network_reachability",
		"inspect_processes_services",
		"tail_app_logs",
		"query_windows_events",
		"read_app_config",
		"capture_screen",
		"capture_error_window_ocr",
		"exec_readonly_shell":
		return true
	default:
		return false
	}
}

// Dispatch routes an RPC method name and JSON params to the corresponding diagnostic method.
func (i *Inspector) Dispatch(method string, rawParams json.RawMessage) (interface{}, error) {
	switch method {
	case "get_host_health":
		return i.GetHostHealth()
	case "check_network_reachability":
		var p NetworkReachabilityParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.CheckNetworkReachability(p)
	case "inspect_processes_services":
		var p InspectProcessesParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.InspectProcessesServices(p)
	case "tail_app_logs":
		var p TailAppLogsParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.TailAppLogs(p)
	case "query_windows_events":
		var p QueryWindowsEventsParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.QueryWindowsEvents(p)
	case "read_app_config":
		var p ReadAppConfigParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.ReadAppConfig(p)
	case "capture_screen", "capture_error_window_ocr":
		var p CaptureScreenParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		// Screen capture discloses whatever is on the employee's display. In local-consent
		// mode the employee must first press "确认单次窗口截屏" on the local page; in managed
		// (standing-authorization) mode there is no such gate.
		if i.sessions != nil && !i.sessions.StandingAuthorized() {
			if err := i.consumeLocalOCRConfirmation(); err != nil {
				return nil, err
			}
		}
		return i.CaptureScreen(p)
	case "exec_readonly_shell":
		var p ExecReadonlyShellParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return i.ExecReadonlyShell(p)
	default:
		return nil, fmt.Errorf("unknown diagnostic method: %s", method)
	}
}

func unmarshalParams(raw json.RawMessage, dst interface{}) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}
	return nil
}
