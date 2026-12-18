package diag

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	DefaultTailLines = 50
	MaxTailLines     = 300
)

// TailAppLogsParams defines input for tail_app_logs.
type TailAppLogsParams struct {
	AppID string `json:"app_id"`
	File  string `json:"file,omitempty"`
	Lines int    `json:"lines,omitempty"`
}

// TailAppLogsResult defines output for tail_app_logs.
type TailAppLogsResult struct {
	AppID      string   `json:"app_id"`
	File       string   `json:"file"`
	LineCount  int      `json:"line_count"`
	MaxAllowed int      `json:"max_allowed"`
	Lines      []string `json:"lines"`
}

// TailAppLogs strictly validates app_id against the configured whitelist, blocks path traversal,
// and returns up to the last 300 lines of the log file.
func (i *Inspector) TailAppLogs(p TailAppLogsParams) (*TailAppLogsResult, error) {
	if i.cfg == nil {
		return nil, errors.New("agent config not initialized")
	}
	appID := strings.TrimSpace(p.AppID)
	if appID == "" {
		return nil, errors.New("app_id is required")
	}
	basePath, ok := i.cfg.LogPaths[appID]
	if !ok || strings.TrimSpace(basePath) == "" {
		return nil, fmt.Errorf("app_id %q is not in log whitelist", appID)
	}

	lines := p.Lines
	if lines <= 0 {
		lines = DefaultTailLines
	}
	if lines > MaxTailLines {
		lines = MaxTailLines
	}

	targetPath, err := resolveWhitelistedLogFile(basePath, p.File)
	if err != nil {
		return nil, err
	}

	tailed, err := readLastLines(targetPath, lines)
	if err != nil {
		return nil, fmt.Errorf("read log file: %w", err)
	}
	if tailed == nil {
		tailed = []string{}
	}

	return &TailAppLogsResult{
		AppID:      appID,
		File:       filepath.Base(targetPath),
		LineCount:  len(tailed),
		MaxAllowed: MaxTailLines,
		Lines:      tailed,
	}, nil
}

func matchLogFileName(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func resolveWhitelistedLogFile(basePath, relFile string) (string, error) {
	absBase, err := filepath.Abs(basePath)
	if err != nil {
		return "", fmt.Errorf("resolve base log path: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", fmt.Errorf("whitelisted log path unavailable: %w", err)
	}

	info, err := os.Stat(realBase)
	if err != nil {
		return "", fmt.Errorf("stat whitelisted log path: %w", err)
	}

	if !info.IsDir() {
		if strings.TrimSpace(relFile) != "" {
			if err := validateRelativeSubpath(relFile); err != nil {
				return "", err
			}
			if !matchLogFileName(filepath.Clean(relFile), filepath.Base(realBase)) {
				return "", errors.New("requested file does not match whitelisted log file")
			}
		}
		return realBase, nil
	}

	// Base path is a directory; require a safe relative filename inside it.
	if strings.TrimSpace(relFile) == "" {
		return "", errors.New("file parameter is required when whitelisted log path is a directory")
	}
	if err := validateRelativeSubpath(relFile); err != nil {
		return "", err
	}

	joined := filepath.Join(realBase, relFile)
	absTarget, err := filepath.Abs(joined)
	if err != nil {
		return "", fmt.Errorf("resolve target path: %w", err)
	}
	if !isWithinBase(realBase, absTarget) {
		return "", errors.New("path traversal blocked: target escapes whitelisted directory")
	}

	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", fmt.Errorf("log file unavailable: %w", err)
	}
	if !isWithinBase(realBase, realTarget) {
		return "", errors.New("path traversal blocked: symlink escapes whitelisted directory")
	}

	tInfo, err := os.Stat(realTarget)
	if err != nil {
		return "", err
	}
	if tInfo.IsDir() {
		return "", errors.New("target path is a directory, not a log file")
	}
	return realTarget, nil
}

func validateRelativeSubpath(p string) error {
	if strings.ContainsRune(p, 0) {
		return errors.New("path traversal blocked: null byte in path")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return errors.New("path traversal blocked: absolute path not allowed")
	}
	// Reject Windows drive letters like C:foo
	if len(p) >= 2 && p[1] == ':' {
		return errors.New("path traversal blocked: drive prefix not allowed")
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if part == ".." {
			return errors.New("path traversal blocked: parent directory reference '..' not allowed")
		}
	}
	return nil
}

func isWithinBase(baseDir, target string) bool {
	rel, err := filepath.Rel(baseDir, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

func readLastLines(path string, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Re-verify opened handle is a regular file to reduce TOCTOU exposure.
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("log target is not a regular file")
	}

	size := st.Size()
	if size == 0 {
		return []string{}, nil
	}

	const chunkSize int64 = 8192
	var buf []byte
	var offset = size
	newlines := 0

	for offset > 0 && newlines <= maxLines+1 {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		chunk := make([]byte, readSize)
		n, err := f.ReadAt(chunk, offset)
		if err != nil && err != io.EOF {
			return nil, err
		}
		chunk = chunk[:n]
		newlines += bytes.Count(chunk, []byte{'\n'})
		buf = append(chunk, buf...)
		// Safety cap at 2 MB of tail data
		if len(buf) >= 2*1024*1024 {
			break
		}
	}

	text := strings.ReplaceAll(string(buf), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return []string{}, nil
	}
	all := strings.Split(text, "\n")
	if len(all) > maxLines {
		all = all[len(all)-maxLines:]
	}
	return all, nil
}
