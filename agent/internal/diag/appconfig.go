package diag

import (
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
	"api-key",
	"private_key",
	"private-key",
	"privatekey",
	"access_key",
	"access-key",
	"accesskey",
	"secret_key",
	"secret-key",
	"credential",
	"credentials",
	"auth_key",
	"auth-key",
	"client_secret",
	"passphrase",
	"密码",
	"口令",
	"密钥",
	"私钥",
	"凭据",
	"凭证",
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

// ReadAppConfig reads only whitelisted config files and automatically redacts
// sensitive lines, PEM blocks, and multi-line YAML/indented sensitive blocks.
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

	f, err := os.Open(realPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("whitelisted config path is not a regular file")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigReadBytes+1))
	if err != nil {
		return nil, err
	}
	truncated := false
	if len(raw) > maxConfigReadBytes {
		raw = raw[:maxConfigReadBytes]
		truncated = true
	}

	content, redacted := redactConfigContent(string(raw))

	return &ReadAppConfigResult{
		ConfigKey:     key,
		File:          filepath.Base(realPath),
		Content:       content,
		RedactedLines: redacted,
		Truncated:     truncated,
	}, nil
}

func redactConfigContent(raw string) (string, int) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" && strings.HasSuffix(normalized, "\n") {
		lines = lines[:len(lines)-1]
	}

	var outLines []string
	redacted := 0
	inPEM := false
	inSensitiveBlock := false
	sensitiveBlockIndent := -1

	for idx := 0; idx < len(lines); idx++ {
		line := lines[idx]

		if inPEM {
			redacted++
			if isPEMEnd(line) {
				inPEM = false
			}
			continue
		}

		if isPEMBegin(line) {
			inPEM = true
			inSensitiveBlock = false
			sensitiveBlockIndent = -1
			outLines = append(outLines, "[REDACTED_PEM_BLOCK]")
			redacted++
			if isPEMEnd(line) {
				inPEM = false
			}
			continue
		}

		if inSensitiveBlock {
			if strings.TrimSpace(line) == "" {
				// Blank line inside a YAML block scalar: keep redacting if the next non-blank line is still deeper.
				if nextNonBlankIndent(lines, idx+1) > sensitiveBlockIndent {
					redacted++
					continue
				}
				inSensitiveBlock = false
				sensitiveBlockIndent = -1
			} else if leadingIndent(line) > sensitiveBlockIndent {
				outLines = append(outLines, "[REDACTED_SENSITIVE_LINE]")
				redacted++
				continue
			} else {
				inSensitiveBlock = false
				sensitiveBlockIndent = -1
			}
		}

		if containsSensitiveKeyword(line) {
			outLines = append(outLines, "[REDACTED_SENSITIVE_LINE]")
			redacted++
			inSensitiveBlock = true
			sensitiveBlockIndent = leadingIndent(line)
			continue
		}

		outLines = append(outLines, line)
	}

	return strings.Join(outLines, "\n"), redacted
}

func isPEMBegin(line string) bool {
	upper := strings.ToUpper(strings.TrimSpace(line))
	return strings.Contains(upper, "-----BEGIN ") && strings.Contains(upper, "-----")
}

func isPEMEnd(line string) bool {
	upper := strings.ToUpper(strings.TrimSpace(line))
	return strings.Contains(upper, "-----END ") && strings.Contains(upper, "-----")
}

func leadingIndent(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n
		}
	}
	return n
}

func nextNonBlankIndent(lines []string, start int) int {
	for i := start; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "" {
			return leadingIndent(lines[i])
		}
	}
	return -1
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
