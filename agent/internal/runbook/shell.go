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
type ExecShellParams struct {
	Shell          string `json:"shell,omitempty"`           // "cmd" | "powershell" | "sh"
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"` // default 30, max 120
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
	if p.TimeoutSeconds > 0 {
		timeout = time.Duration(p.TimeoutSeconds) * time.Second
	}
	if timeout > MaxApprovedShellTimeout {
		timeout = MaxApprovedShellTimeout
	}

	return diag.ExecuteShellCommand(context.Background(), normShell, p.Command, timeout)
}
