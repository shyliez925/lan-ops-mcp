//go:build !windows

package diag

import "runtime"

// QueryWindowsEvents returns a clear structured compatibility response on Linux/Unix for integration testing.
func (i *Inspector) QueryWindowsEvents(p QueryWindowsEventsParams) (*QueryWindowsEventsResult, error) {
	logName, minutes, _, err := normalizeEventParams(p)
	if err != nil {
		return nil, err
	}
	return &QueryWindowsEventsResult{
		Supported:          false,
		Platform:           runtime.GOOS,
		LogName:            logName,
		QueryWindowMinutes: minutes,
		Events:             []WindowsEventRecord{},
		Message:            "Windows Event Log is only available on Windows hosts; returning empty compatibility result on " + runtime.GOOS,
	}, nil
}
