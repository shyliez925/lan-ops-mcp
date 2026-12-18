package diag

import (
	"fmt"
	"strings"
)

// QueryWindowsEventsParams defines input for query_windows_events.
type QueryWindowsEventsParams struct {
	LogName   string `json:"log_name,omitempty"`   // Application, System, Security
	Minutes   int    `json:"minutes,omitempty"`    // default 30, max 1440
	MaxEvents int    `json:"max_events,omitempty"` // default 50, max 200
}

// WindowsEventRecord represents a single Error/Critical Windows Event Log entry.
type WindowsEventRecord struct {
	LogName   string `json:"log_name"`
	Level     string `json:"level"`
	Timestamp string `json:"timestamp,omitempty"`
	RawXML    string `json:"raw_xml"`
}

// QueryWindowsEventsResult defines output for query_windows_events.
type QueryWindowsEventsResult struct {
	Supported          bool                 `json:"supported"`
	Platform           string               `json:"platform"`
	LogName            string               `json:"log_name"`
	QueryWindowMinutes int                  `json:"query_window_minutes"`
	Events             []WindowsEventRecord `json:"events"`
	Message            string               `json:"message,omitempty"`
}

func normalizeEventParams(p QueryWindowsEventsParams) (string, int, int, error) {
	logName := strings.TrimSpace(p.LogName)
	if logName == "" {
		logName = "Application"
	}
	switch logName {
	case "Application", "System", "Security":
	default:
		return "", 0, 0, fmt.Errorf("log_name %q is not allowed (must be Application, System, or Security)", logName)
	}

	minutes := p.Minutes
	if minutes <= 0 {
		minutes = 30
	}
	if minutes > 1440 {
		minutes = 1440
	}

	maxEvents := p.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 50
	}
	if maxEvents > 200 {
		maxEvents = 200
	}
	return logName, minutes, maxEvents, nil
}
