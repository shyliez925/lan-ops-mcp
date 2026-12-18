package diag

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxConfigReadBytes = 256 * 1024

var sensitiveKeywords = []string{
	"password",
	"passwd",
	"pwd",
	"secret",
	"token",
	"api_key",
	"apikey",
	"private_key",
	"access_key",
}

// ReadAppConfigParams defines input for read_app_config.
type ReadAppConfigParams struct {
	ConfigKey string `json:"config_key"`
}

// ReadAppConfigResult defines output for read_app_config.
type ReadAppConfigResult struct {
	ConfigKey     string `json:"config_key"`
	File          string `json:"file"`
	Content       string `json:"content"`
	RedactedLines int    `json:"redacted_lines"`
	Truncated     bool   `json:"truncated"`
}

// ReadAppConfig reads only whitelisted config files and automatically filters out lines
// containing sensitive credentials such as password or secret.
func (i *Inspector) ReadAppConfig(p ReadAppConfigParams) (*ReadAppConfigResult, error) {
	if i.cfg == nil {
		return nil, errors.New("agent config not initialized")
	}
	key := strings.TrimSpace(p.ConfigKey)
	if key == "" {
		return nil, errors.New("config_key is required")
	}
	path, ok := i.cfg.ConfigPaths[key]
	if !ok || strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("config_key %q is not in config whitelist", key)
	}

	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("config file unavailable: %w", err)
	}
	st, err := os.Stat(realPath)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, errors.New("whitelisted config path is a directory, not a file")
	}

	f, err := os.Open(realPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigReadBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(raw) > maxConfigReadBytes {
		raw = raw[:maxConfigReadBytes]
		truncated = true
	}

	var outLines []string
	redacted := 0
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if containsSensitiveKeyword(line) {
			outLines = append(outLines, "[REDACTED_SENSITIVE_LINE]")
			redacted++
		} else {
			outLines = append(outLines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return &ReadAppConfigResult{
		ConfigKey:     key,
		File:          filepath.Base(realPath),
		Content:       strings.Join(outLines, "\n"),
		RedactedLines: redacted,
		Truncated:     truncated,
	}, nil
}

func containsSensitiveKeyword(line string) bool {
	lower := strings.ToLower(line)
	for _, kw := range sensitiveKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
