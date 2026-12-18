package runbook

import (
	"context"
	"time"

	"lan-ops-mcp/agent/internal/diag"
)

const (
	// DefaultApprovedShellTimeout is the default L2 approved shell timeout (30s).
	DefaultApprovedShellTimeout = 30 * time.Second
	// MaxApprovedShellTimeout is the upper bound for L2 approved shell timeout (120s).
	MaxApprovedShellTimeout = 120 * time.Second
)

// ExecShellParams defines input for L2 Hub-approved shell execution (`runbook.exec_shell`).
// The hub sends `timeout_sec`; `timeout_seconds` is accepted for backward compatibility.
type ExecShellParams struct {
	Shell          string `json:"shell,omitempty"` // "cmd" | "powershell" | "sh"
	Command        string `json:"command"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`     // default 30, max 120
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"` // legacy alias for TimeoutSec
}

// effectiveTimeoutSec resolves the hub-supplied timeout across both field spellings.
func (p ExecShellParams) effectiveTimeoutSec() int {
	if p.TimeoutSec > 0 {
		return p.TimeoutSec
	}
	return p.TimeoutSeconds
}

// ExecShell runs an IT-approved L2 shell command after enforcing the absolute L3 redline.
// Even if Hub issued a valid `exec_approved` token, any command hitting L3 redlines is rejected.
func (e *Executor) ExecShell(p ExecShellParams) (*diag.ShellExecResult, error) {
	if err := diag.CheckL3Redline(p.Command); err != nil {
		return nil, err
	}

	normShell, err := diag.NormalizeShell(p.Shell)
	if err != nil {
		return nil, err
	}

	timeout := DefaultApprovedShellTimeout
	if secs := p.effectiveTimeoutSec(); secs > 0 {
		timeout = time.Duration(secs) * time.Second
	}
	if timeout > MaxApprovedShellTimeout {
		timeout = MaxApprovedShellTimeout
	}

	return diag.ExecuteShellCommand(context.Background(), normShell, p.Command, timeout)
}
