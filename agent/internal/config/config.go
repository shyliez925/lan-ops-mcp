package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultLocalControlAddr     = "127.0.0.1:19876"
	DefaultHeartbeatIntervalSec = 30
	DefaultSessionTTLMinutes    = 15
	AgentVersion                = "1.1.0"
)

var (
	utf8BOM = []byte{0xEF, 0xBB, 0xBF}
	warnf   = log.Printf
)

// TLSConfig holds mTLS certificate settings for connecting to Ops-MCP Hub.
type TLSConfig struct {
	CACert                     string `json:"ca_cert"`
	ClientCert                 string `json:"client_cert"`
	ClientKey                  string `json:"client_key"`
	InsecureSkipVerify         bool   `json:"insecure_skip_verify"`
	AllowInsecureSkipVerifyAck bool   `json:"allow_insecure_skip_verify_ack"`
}

// Config defines the runtime configuration and strict security whitelists for ops-agent.
type Config struct {
	HubURL               string            `json:"hub_url"`
	AgentToken           string            `json:"agent_token"`
	HubEd25519PublicKey  string            `json:"hub_ed25519_public_key"`
	TLS                  TLSConfig         `json:"tls"`
	HostID               string            `json:"host_id"`
	Dept                 string            `json:"dept"`
	LocalControlAddr     string            `json:"local_control_addr"`
	HeartbeatIntervalSec int               `json:"heartbeat_interval_sec"`
	SessionTTLMinutes    int               `json:"session_ttl_minutes"`
	LogPaths             map[string]string `json:"log_paths"`
	ConfigPaths          map[string]string `json:"config_paths"`
	AllowedServices      []string          `json:"allowed_services"`
	AllowedCacheDirs     map[string]string `json:"allowed_cache_dirs"`
	AllowedShareMappings map[string]string `json:"allowed_share_mappings"`
}

// Default returns a safe baseline configuration.
func Default() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	return &Config{
		HubURL:               "ws://127.0.0.1:8080/ws/agent",
		HostID:               hostname,
		Dept:                 "general",
		LocalControlAddr:     DefaultLocalControlAddr,
		HeartbeatIntervalSec: DefaultHeartbeatIntervalSec,
		SessionTTLMinutes:    DefaultSessionTTLMinutes,
		LogPaths:             map[string]string{},
		ConfigPaths:          map[string]string{},
		AllowedServices:      []string{},
		AllowedCacheDirs:     map[string]string{},
		AllowedShareMappings: map[string]string{},
	}
}

// Load reads a JSON or YAML configuration file from path and applies defaults.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, utf8BOM)

	cfg := Default()
	ext := strings.ToLower(filepath.Ext(path))
	trimmed := bytes.TrimSpace(raw)

	if ext == ".yaml" || ext == ".yml" || (len(trimmed) > 0 && trimmed[0] != '{') {
		if err := parseSimpleYAML(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse yaml config %q: %w", path, err)
		}
	} else {
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse json config %q: %w", path, err)
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ApplyDefaults fills missing optional fields and ensures maps are non-nil.
func (c *Config) ApplyDefaults() {
	if c.AgentToken == "" {
		if envTok := strings.TrimSpace(os.Getenv("OPS_AGENT_TOKEN")); envTok != "" {
			c.AgentToken = envTok
		}
	}
	if strings.TrimSpace(c.HubEd25519PublicKey) == "" {
		if envPub := strings.TrimSpace(os.Getenv("OPS_AGENT_HUB_PUBKEY")); envPub != "" {
			c.HubEd25519PublicKey = envPub
		}
	}
	if c.HostID == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			c.HostID = h
		} else {
			c.HostID = "unknown-host"
		}
	}
	if c.Dept == "" {
		c.Dept = "general"
	}
	if c.LocalControlAddr == "" {
		c.LocalControlAddr = DefaultLocalControlAddr
	}
	if c.HeartbeatIntervalSec <= 0 {
		c.HeartbeatIntervalSec = DefaultHeartbeatIntervalSec
	}
	if c.SessionTTLMinutes <= 0 {
		c.SessionTTLMinutes = DefaultSessionTTLMinutes
	}
	if c.LogPaths == nil {
		c.LogPaths = map[string]string{}
	}
	if c.ConfigPaths == nil {
		c.ConfigPaths = map[string]string{}
	}
	if c.AllowedCacheDirs == nil {
		c.AllowedCacheDirs = map[string]string{}
	}
	if c.AllowedShareMappings == nil {
		c.AllowedShareMappings = map[string]string{}
	}
}

// Validate checks mandatory configuration fields and transport security constraints.
func (c *Config) Validate() error {
	if c.HubURL == "" {
		return errors.New("config: hub_url is required")
	}
	u, err := url.Parse(c.HubURL)
	if err != nil {
		return fmt.Errorf("config: invalid hub_url %q: %w", c.HubURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return fmt.Errorf("config: hub_url must start with ws:// or wss://, got %q", c.HubURL)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("config: hub_url %q is missing hostname", c.HubURL)
	}
	if scheme == "ws" && !isLoopbackHost(host) {
		return fmt.Errorf("config: plaintext ws:// is only allowed for loopback hosts (127.0.0.1, localhost, ::1); non-loopback hub %q must use wss://", host)
	}
	if (c.TLS.ClientCert != "" && c.TLS.ClientKey == "") || (c.TLS.ClientCert == "" && c.TLS.ClientKey != "") {
		return errors.New("config: tls.client_cert and tls.client_key must both be set for mTLS")
	}
	if c.TLS.InsecureSkipVerify {
		if !c.TLS.AllowInsecureSkipVerifyAck {
			return errors.New("config: tls.insecure_skip_verify=true requires explicit tls.allow_insecure_skip_verify_ack=true")
		}
		warnf("WARNING [SECURITY]: tls.insecure_skip_verify is enabled (acknowledged via allow_insecure_skip_verify_ack); TLS certificate verification is DISABLED!")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// IsServiceAllowed returns true if name is explicitly present in AllowedServices.
func (c *Config) IsServiceAllowed(name string) bool {
	if name == "" {
		return false
	}
	for _, allowed := range c.AllowedServices {
		if strings.EqualFold(allowed, name) {
			return true
		}
	}
	return false
}

// parseSimpleYAML parses flat keys, single-level maps, and string lists in YAML
// without any external dependencies.
func parseSimpleYAML(data []byte, cfg *Config) error {
	data = bytes.TrimPrefix(data, utf8BOM)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	section := ""
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		rawLine := scanner.Text()
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		trimmed := strings.TrimSpace(line)

		if indent == 0 {
			section = ""
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				return fmt.Errorf("line %d: invalid yaml syntax", lineNum)
			}
			if v == "" {
				if !isKnownYAMLSection(k) {
					warnf("WARNING [config]: unknown YAML section %q at line %d (ignored)", k, lineNum)
				}
				section = k
				continue
			}
			if err := setTopLevelField(cfg, k, unquoteYAML(v), lineNum); err != nil {
				return fmt.Errorf("line %d: %w", lineNum, err)
			}
			continue
		}

		if section == "" {
			return fmt.Errorf("line %d: unexpected indentation without section", lineNum)
		}

		if strings.HasPrefix(trimmed, "- ") {
			item := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if section == "allowed_services" {
				cfg.AllowedServices = append(cfg.AllowedServices, item)
			} else if isKnownYAMLSection(section) {
				warnf("WARNING [config]: unexpected list item in YAML section %q at line %d (ignored)", section, lineNum)
			}
			continue
		}

		k, v, ok := splitYAMLKV(trimmed)
		if !ok {
			return fmt.Errorf("line %d: invalid nested yaml syntax", lineNum)
		}
		val := unquoteYAML(v)
		switch section {
		case "tls":
			switch k {
			case "ca_cert":
				cfg.TLS.CACert = val
			case "client_cert":
				cfg.TLS.ClientCert = val
			case "client_key":
				cfg.TLS.ClientKey = val
			case "insecure_skip_verify":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid bool %q", lineNum, val)
				}
				cfg.TLS.InsecureSkipVerify = b
			case "allow_insecure_skip_verify_ack":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid bool %q", lineNum, val)
				}
				cfg.TLS.AllowInsecureSkipVerifyAck = b
			default:
				warnf("WARNING [config]: unknown YAML key %q in section \"tls\" at line %d (ignored)", k, lineNum)
			}
		case "log_paths":
			cfg.LogPaths[k] = val
		case "config_paths":
			cfg.ConfigPaths[k] = val
		case "allowed_cache_dirs":
			cfg.AllowedCacheDirs[k] = val
		case "allowed_share_mappings":
			cfg.AllowedShareMappings[k] = val
		default:
			// Unknown section already warned when section header was parsed
		}
	}
	return scanner.Err()
}

func isKnownYAMLSection(section string) bool {
	switch section {
	case "tls", "log_paths", "config_paths", "allowed_services", "allowed_cache_dirs", "allowed_share_mappings":
		return true
	default:
		return false
	}
}

func setTopLevelField(cfg *Config, key, val string, lineNum int) error {
	switch key {
	case "hub_url":
		cfg.HubURL = val
	case "agent_token":
		cfg.AgentToken = val
	case "hub_ed25519_public_key":
		cfg.HubEd25519PublicKey = val
	case "host_id":
		cfg.HostID = val
	case "dept":
		cfg.Dept = val
	case "local_control_addr":
		cfg.LocalControlAddr = val
	case "heartbeat_interval_sec":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid int for heartbeat_interval_sec: %w", err)
		}
		cfg.HeartbeatIntervalSec = n
	case "session_ttl_minutes":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid int for session_ttl_minutes: %w", err)
		}
		cfg.SessionTTLMinutes = n
	default:
		warnf("WARNING [config]: unknown YAML configuration key %q at line %d (ignored)", key, lineNum)
	}
	return nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func splitYAMLKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(s[:idx])
	val := strings.TrimSpace(s[idx+1:])
	return unquoteYAML(key), val, true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
