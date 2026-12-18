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
// The hub sends `timeout_sec`; `timeout_seconds` is accepted for backward compatibility.
type ExecReadonlyShellParams struct {
	Shell          string `json:"shell,omitempty"` // "cmd" | "powershell" | "sh"
	Command        string `json:"command"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`     // default 15, max 30
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"` // legacy alias for TimeoutSec
}

// effectiveTimeoutSec resolves the hub-supplied timeout across both field spellings.
func (p ExecReadonlyShellParams) effectiveTimeoutSec() int {
	if p.TimeoutSec > 0 {
		return p.TimeoutSec
	}
	return p.TimeoutSeconds
}

// ShellExecResult defines output for both L1 (`exec_readonly_shell`) and L2 (`runbook.exec_shell`).
type ShellExecResult struct {
	Shell      string `json:"shell"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
	// Truncated reports that stdout and/or stderr hit MaxShellOutputBytes.
	Truncated bool `json:"truncated,omitempty"`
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
	// PowerShell resolves unambiguous parameter prefixes, so -ec / -enco / -enod ... are all
	// -EncodedCommand. Match every prefix from -e(n)c... upward (minimum "-ec", since "-e"
	// alone is ambiguous with -ExecutionPolicy).
	{name: "-encodedcommand", re: regexp.MustCompile(`(?i)(?:^|\s)-(?:ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:\s|:|$)`)},
	{name: "invoke-webrequest", re: regexp.MustCompile(`(?i)invoke-webrequest`)},
	{name: "certutil", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])certutil(?:\.exe)?(?:\s|$)`)},
	{name: "bitsadmin", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])bitsadmin(?:\.exe)?(?:\s|$)`)},
	// Download / staging LOLBins
	{name: "mshta", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])mshta(?:\.exe)?(?:\s|$)`)},
	{name: "rundll32", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])rundll32(?:\.exe)?(?:\s|$)`)},
	{name: "regsvr32", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])regsvr32(?:\.exe)?(?:\s|$)`)},
	{name: "wscript/cscript", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])(?:wscript|cscript)(?:\.exe)?(?:\s|$)`)},
	{name: "curl/wget/tftp/ftp download", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])(?:curl|wget|tftp|ftp)(?:\.exe)?(?:\s|$)`)},
	{name: "powershell -file/executionpolicy", re: regexp.MustCompile(`(?i)(?:^|\s)-(?:file|executionpolicy|ep|windowstyle)\b`)},
	// Destructive filesystem / account / service / scheduling commands
	{name: "del/erase/rd/rmdir", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])(?:del|erase|rd|rmdir)(?:\.exe)?(?:\s|$)`)},
	{name: "Remove-Item", re: regexp.MustCompile(`(?i)\bremove-item\b`)},
	{name: "reg add/import", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])reg(?:\.exe)?\s+(?:add|import)(?:\s|$)`)},
	{name: "net user/localgroup", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])net(?:\.exe)?\s+(?:user|localgroup)(?:\s|$)`)},
	{name: "sc config/delete/stop", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])sc(?:\.exe)?\s+(?:config|delete|stop|create|failure)(?:\s|$)`)},
	{name: "schtasks create/delete", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])schtasks(?:\.exe)?\s+/(?:create|delete|change)(?:\s|$)`)},
	{name: "Set-ExecutionPolicy", re: regexp.MustCompile(`(?i)\bset-executionpolicy\b`)},
	{name: "Stop-Service/Remove-*", re: regexp.MustCompile(`(?i)\b(?:stop-service|remove-item|remove-service|stop-process|taskkill)\b`)},
	{name: "shutdown/logoff", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])(?:shutdown|logoff)(?:\.exe)?(?:\s|$)`)},
	{name: "icacls/takeown", re: regexp.MustCompile(`(?i)(?:^|[\s|;&<>()'"` + "`" + `])(?:icacls|takeown)(?:\.exe)?(?:\s|$)`)},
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
	// cmd.exe expands %VAR% AFTER validation, so a validated command can execute
	// something different from what was checked. Reject env expansion outright.
	if normShell == "cmd" && strings.ContainsRune(command, '%') {
		return "", errors.New("readonly_shell_rejected: environment variable expansion (%) is not allowed")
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
			// route is read-only only for print/help; add/delete/change modify the routing table.
			if head == "route" && len(tokens) >= 2 {
				if sub := strings.ToLower(tokens[1]); sub == "add" || sub == "delete" || sub == "change" || sub == "-f" || sub == "flush" {
					return "", fmt.Errorf("readonly_shell_rejected: route subcommand %q is mutating", tokens[1])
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
			// ip is read-only only for show/list forms. `ip <obj> <verb> ...` mutates when the
			// verb is add/del/set/flush etc., including the `ip link set` and `ip route flush`
			// shapes where the object is the second token.
			if head == "ip" && len(tokens) >= 2 {
				mutating := map[string]bool{
					"add": true, "del": true, "delete": true, "set": true,
					"flush": true, "replace": true, "change": true, "down": true, "up": true,
				}
				sub := strings.ToLower(tokens[1])
				if mutating[sub] {
					return "", fmt.Errorf("readonly_shell_rejected: ip subcommand %q is mutating", tokens[1])
				}
				// `ip link set ...`, `ip route add ...`, `ip addr add ...`: the verb is third.
				if len(tokens) >= 3 {
					if verb := strings.ToLower(tokens[2]); mutating[verb] {
						return "", fmt.Errorf(
							"readonly_shell_rejected: ip %s %s is mutating", sub, tokens[2])
					}
				}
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

// decodeConsoleOutput converts legacy-codepage shell output to UTF-8.
// cmd.exe / powershell.exe on a ZH-CN Windows emit GBK (cp936), not UTF-8, so
// Chinese diagnostics would otherwise reach the hub/LLM as mojibake.
func decodeConsoleOutput(b *limitedBuffer) string {
	raw := b.buf.Bytes()
	if len(raw) == 0 {
		return ""
	}
	return decodeOEMBytes(raw)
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
	configureProcessTree(cmd)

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
			// Kill the whole tree: the direct child exiting is not enough when it
			// spawned grandchildren that outlive the timeout window.
			killProcessTree(cmd)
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
		Stdout:     decodeConsoleOutput(stdoutBuf),
		Stderr:     decodeConsoleOutput(stderrBuf),
		DurationMS: durationMS,
		Truncated:  stdoutBuf.truncated || stderrBuf.truncated,
	}, nil
}

// ExecReadonlyShell validates and executes an L1 read-only diagnostic shell command.
func (i *Inspector) ExecReadonlyShell(p ExecReadonlyShellParams) (*ShellExecResult, error) {
	normShell, err := ValidateReadonlyCommand(p.Shell, p.Command)
	if err != nil {
		return nil, err
	}

	timeout := DefaultReadonlyShellTimeout
	if secs := p.effectiveTimeoutSec(); secs > 0 {
		timeout = time.Duration(secs) * time.Second
	}
	if timeout > MaxReadonlyShellTimeout {
		timeout = MaxReadonlyShellTimeout
	}

	return ExecuteShellCommand(context.Background(), normShell, p.Command, timeout)
}
