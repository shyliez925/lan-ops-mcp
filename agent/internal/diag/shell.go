package diag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultReadonlyShellTimeout is the default L1 read-only shell timeout (15s).
	DefaultReadonlyShellTimeout = 15 * time.Second
	// MaxReadonlyShellTimeout is the upper bound for L1 read-only shell timeout (30s).
	MaxReadonlyShellTimeout = 30 * time.Second
	// MaxShellOutputBytes is the stdout/stderr truncation cap (32KB).
	MaxShellOutputBytes = 32 * 1024
)

// ExecReadonlyShellParams defines input for L1 read-only shell execution (`exec_readonly_shell`).
type ExecReadonlyShellParams struct {
	Shell          string `json:"shell,omitempty"`           // "cmd" | "powershell" | "sh"
	Command        string `json:"command"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"` // default 15, max 30
}

// ShellExecResult defines output for both L1 (`exec_readonly_shell`) and L2 (`runbook.exec_shell`).
type ShellExecResult struct {
	Shell      string `json:"shell"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
}

type redlineRule struct {
	name string
	re   *regexp.Regexp
}

// l3RedlineRules defines absolute L3 redline commands and sensitive file paths
// that MUST be rejected in both L1 read-only and L2 Hub-approved shell channels.
var l3RedlineRules = []redlineRule{
	// Destructive disk / boot / shadow / registry commands
	{name: "format", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])format(?:\.com|\.exe)?(?:\s|$)`)},
	{name: "diskpart", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])diskpart(?:\.exe)?(?:\s|$)`)},
	{name: "vssadmin", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])vssadmin(?:\.exe)?(?:\s|$)`)},
	{name: "bcdedit", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])bcdedit(?:\.exe)?(?:\s|$)`)},
	{name: "reg delete", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])reg(?:\.exe)?\s+delete(?:\s|$)`)},
	// Dynamic code execution / obfuscation / LOLBins
	{name: "iex", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])iex(?:\s|$|[('"` + "`" + `])`)},
	{name: "invoke-expression", re: regexp.MustCompile(`(?i)invoke-expression`)},
	{name: "-encodedcommand", re: regexp.MustCompile(`(?i)(?:^|\s)-encodedcommand(?:\s|$)`)},
	{name: "-enc", re: regexp.MustCompile(`(?i)(?:^|\s)-enc(?:\s|$)`)},
	{name: "invoke-webrequest", re: regexp.MustCompile(`(?i)invoke-webrequest`)},
	{name: "certutil", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])certutil(?:\.exe)?(?:\s|$)`)},
	{name: "bitsadmin", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])bitsadmin(?:\.exe)?(?:\s|$)`)},
	// Sensitive credential / key / browser database paths
	{name: "SAM", re: regexp.MustCompile(`(?i)(?:^|[\s\\/:."'=-])sam(?:$|[\s\\/:."'])`)},
	{name: "NTDS", re: regexp.MustCompile(`(?i)(?:^|[\s\\/:."'=-])ntds(?:\.dit)?(?:$|[\s\\/:."'])`)},
	{name: "agent.key", re: regexp.MustCompile(`(?i)agent\.key`)},
	{name: "hub.key", re: regexp.MustCompile(`(?i)hub\.key`)},
	{name: "ca.key", re: regexp.MustCompile(`(?i)ca\.key`)},
	{name: "/etc/shadow", re: regexp.MustCompile(`(?i)/etc/shadow`)},
	{name: "Login Data", re: regexp.MustCompile(`(?i)login\s+data`)},
}

// CheckL3Redline enforces the absolute L3 redline shared across L1 and L2 shell execution.
func CheckL3Redline(command string) error {
	if strings.TrimSpace(command) == "" {
		return errors.New("shell command is required")
	}
	if strings.ContainsRune(command, '\x00') {
		return errors.New("l3_redline_blocked: null byte in command")
	}
	for _, rule := range l3RedlineRules {
		if rule.re.MatchString(command) {
			return fmt.Errorf("l3_redline_blocked: forbidden command or sensitive path (%s)", rule.name)
		}
	}
	return nil
}

var (
	l1CmdWhitelist = map[string]bool{
		"dir":         true,
		"type":        true,
		"ipconfig":    true,
		"ping":        true,
		"tracert":     true,
		"nslookup":    true,
		"netstat":     true,
		"route":       true,
		"tasklist":    true,
		"systeminfo":  true,
		"whoami":      true,
		"hostname":    true,
		"ver":         true,
		"sc":          true, // restricted to query / qc below
		"wmic":        true, // restricted to containing "get" below
		"findstr":     true,
		"tnsping":     true,
		"arp":         true,
		"driverquery": true,
	}

	l1PowerShellWhitelist = map[string]bool{
		"get-childitem":              true,
		"get-content":                true,
		"get-item":                   true,
		"get-itemproperty":           true,
		"get-process":                true,
		"get-service":                true,
		"get-nettcpconnection":       true,
		"get-netipaddress":           true,
		"get-netroute":               true,
		"get-dnsclientserveraddress": true,
		"get-eventlog":               true,
		"get-winevent":               true,
		"get-computerinfo":           true,
		"test-netconnection":         true,
		"select-string":              true,
		"select-object":              true,
		"where-object":               true,
		"format-table":               true,
		"measure-object":             true,
	}

	l1LinuxWhitelist = map[string]bool{
		"ls":       true,
		"cat":      true,
		"head":     true,
		"tail":     true,
		"ps":       true,
		"df":       true,
		"free":     true,
		"uname":    true,
		"ip":       true,
		"ss":       true,
		"ping":     true,
		"id":       true,
		"whoami":   true,
		"hostname": true,
		"grep":     true,
		"stat":     true,
		"uptime":   true,
	}
)

// NormalizeShell resolves an empty or mixed-case shell identifier to "cmd", "powershell", or "sh".
func NormalizeShell(shell string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(shell))
	if s == "" {
		if runtime.GOOS == "windows" {
			return "cmd", nil
		}
		return "sh", nil
	}
	switch s {
	case "cmd", "powershell", "sh":
		return s, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (must be cmd, powershell, or sh)", shell)
	}
}

// ValidateReadonlyCommand enforces L3 redlines, rejects shell injection/redirection operators,
// and verifies that every pipeline segment's leading command is in the L1 read-only whitelist.
func ValidateReadonlyCommand(shell, command string) (string, error) {
	normShell, err := NormalizeShell(shell)
	if err != nil {
		return "", err
	}
	if err := CheckL3Redline(command); err != nil {
		return "", err
	}

	// Reject redirection, command chaining, subshell, backtick, and newline operators.
	forbiddenSubstrs := []string{
		">>", ">", "<", "&&", "&", "||", ";", "`", "$(", "\n", "\r",
	}
	for _, bad := range forbiddenSubstrs {
		if strings.Contains(command, bad) {
			return "", fmt.Errorf("readonly_shell_rejected: forbidden operator %q", bad)
		}
	}

	segments := strings.Split(command, "|")
	for _, rawSeg := range segments {
		seg := strings.TrimSpace(rawSeg)
		if seg == "" {
			return "", errors.New("readonly_shell_rejected: empty pipeline segment")
		}
		tokens := strings.Fields(seg)
		if len(tokens) == 0 {
			return "", errors.New("readonly_shell_rejected: empty pipeline segment")
		}
		head := strings.ToLower(tokens[0])
		head = strings.TrimSuffix(head, ".exe")

		switch normShell {
		case "cmd":
			if !l1CmdWhitelist[head] {
				return "", fmt.Errorf("readonly_shell_rejected: command %q is not in cmd read-only whitelist", tokens[0])
			}
			if head == "sc" {
				if len(tokens) < 2 {
					return "", errors.New("readonly_shell_rejected: sc requires query or qc subcommand")
				}
				sub := strings.ToLower(tokens[1])
				if sub != "query" && sub != "qc" {
					return "", fmt.Errorf("readonly_shell_rejected: sc subcommand %q is not allowed (only query/qc)", tokens[1])
				}
			}
			if head == "wmic" {
				hasGet := false
				for _, tok := range tokens[1:] {
					lt := strings.ToLower(tok)
					if lt == "call" || lt == "delete" || lt == "set" || lt == "create" {
						return "", fmt.Errorf("readonly_shell_rejected: wmic verb %q is not allowed", tok)
					}
					if lt == "get" {
						hasGet = true
					}
				}
				if !hasGet {
					return "", errors.New("readonly_shell_rejected: wmic command must contain 'get'")
				}
			}
		case "powershell":
			if !l1PowerShellWhitelist[head] {
				return "", fmt.Errorf("readonly_shell_rejected: cmdlet %q is not in powershell read-only whitelist", tokens[0])
			}
		case "sh":
			if !l1LinuxWhitelist[head] {
				return "", fmt.Errorf("readonly_shell_rejected: command %q is not in sh read-only whitelist", tokens[0])
			}
		}
	}

	return normShell, nil
}

// limitedBuffer caps captured command output at maxBytes to prevent memory exhaustion.
type limitedBuffer struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remaining := b.maxBytes - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return origLen, nil
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

// ExecuteShellCommand runs command in the specified shell with a timeout and 32KB output cap.
func ExecuteShellCommand(ctx context.Context, shell, command string, timeout time.Duration) (*ShellExecResult, error) {
	normShell, err := NormalizeShell(shell)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = DefaultReadonlyShellTimeout
	}

	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	switch normShell {
	case "cmd":
		cmd = exec.CommandContext(cmdCtx, "cmd.exe", "/C", command)
	case "powershell":
		cmd = exec.CommandContext(cmdCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command)
	case "sh":
		cmd = exec.CommandContext(cmdCtx, "/bin/sh", "-c", command)
	default:
		return nil, fmt.Errorf("unsupported shell: %s", normShell)
	}

	stdoutBuf := &limitedBuffer{maxBytes: MaxShellOutputBytes}
	stderrBuf := &limitedBuffer{maxBytes: MaxShellOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	runErr := cmd.Run()
	durationMS := time.Since(start).Milliseconds()

	exitCode := 0
	if runErr != nil {
		if cmdCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("shell command timed out after %s", timeout)
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("execute %s command: %w", normShell, runErr)
		}
	}

	return &ShellExecResult{
		Shell:      normShell,
		Command:    command,
		ExitCode:   exitCode,
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		DurationMS: durationMS,
	}, nil
}

// ExecReadonlyShell validates and executes an L1 read-only diagnostic shell command.
func (i *Inspector) ExecReadonlyShell(p ExecReadonlyShellParams) (*ShellExecResult, error) {
	normShell, err := ValidateReadonlyCommand(p.Shell, p.Command)
	if err != nil {
		return nil, err
	}

	timeout := DefaultReadonlyShellTimeout
	if p.TimeoutSeconds > 0 {
		timeout = time.Duration(p.TimeoutSeconds) * time.Second
	}
	if timeout > MaxReadonlyShellTimeout {
		timeout = MaxReadonlyShellTimeout
	}

	return ExecuteShellCommand(context.Background(), normShell, p.Command, timeout)
}
