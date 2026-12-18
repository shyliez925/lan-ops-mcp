package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigAgentTokenAndEnvFallback(t *testing.T) {
	t.Setenv("OPS_AGENT_TOKEN", "env-secret-token-123")
	cfg := Default()
	cfg.ApplyDefaults()
	if cfg.AgentToken != "env-secret-token-123" {
		t.Fatalf("expected AgentToken from OPS_AGENT_TOKEN, got %q", cfg.AgentToken)
	}

	// Explicit config value takes precedence over env var
	cfg2 := Default()
	cfg2.AgentToken = "explicit-token"
	cfg2.ApplyDefaults()
	if cfg2.AgentToken != "explicit-token" {
		t.Fatalf("expected explicit AgentToken to win, got %q", cfg2.AgentToken)
	}
}

func TestConfigValidatePlaintextWSAndInsecureSkipVerify(t *testing.T) {
	// 1. Loopback ws:// is allowed
	for _, u := range []string{
		"ws://127.0.0.1:8080/ws/agent",
		"ws://localhost:8080/ws/agent",
		"ws://[::1]:8080/ws/agent",
	} {
		cfg := Default()
		cfg.HubURL = u
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected loopback ws URL %q to be allowed, got: %v", u, err)
		}
	}

	// 2. Non-loopback ws:// MUST be rejected
	for _, u := range []string{
		"ws://10.10.1.50:8080/ws/agent",
		"ws://ops-hub.internal.lan:8080/ws/agent",
	} {
		cfg := Default()
		cfg.HubURL = u
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected non-loopback ws URL %q to be rejected", u)
		}
	}

	// 3. Non-loopback wss:// is allowed
	cfg := Default()
	cfg.HubURL = "wss://ops-hub.internal.lan:8443/ws/agent"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected wss:// URL to be allowed, got: %v", err)
	}

	// 4. insecure_skip_verify without ack MUST be rejected
	cfg.TLS.InsecureSkipVerify = true
	cfg.TLS.AllowInsecureSkipVerifyAck = false
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected insecure_skip_verify without ack to be rejected")
	}

	// 5. insecure_skip_verify with explicit ack is allowed and logs warning
	var warnings []string
	origWarn := warnf
	warnf = func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	defer func() { warnf = origWarn }()

	cfg.TLS.AllowInsecureSkipVerifyAck = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected insecure_skip_verify with ack to succeed, got: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "insecure_skip_verify") {
		t.Fatalf("expected security warning for insecure_skip_verify, got: %v", warnings)
	}
}

func TestConfigLoadYAMLWithUTF8BOMAndUnknownKeyWarning(t *testing.T) {
	var warnings []string
	origWarn := warnf
	warnf = func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	defer func() { warnf = origWarn }()

	tmp := t.TempDir()
	yamlPath := filepath.Join(tmp, "agent.yaml")
	content := "\xef\xbb\xbf" + strings.Join([]string{
		"hub_url: wss://hub.internal.lan:8443/ws/agent",
		"agent_token: tok-yaml-999",
		"host_id: win-01",
		"unknown_top_key: foo",
		"tls:",
		"  ca_cert: ca.crt",
		"  unknown_tls_opt: true",
		"unknown_section:",
		"  bar: baz",
	}, "\n")
	if err := os.WriteFile(yamlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load YAML with UTF-8 BOM failed: %v", err)
	}
	if cfg.HubURL != "wss://hub.internal.lan:8443/ws/agent" || cfg.AgentToken != "tok-yaml-999" || cfg.HostID != "win-01" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if len(warnings) < 3 {
		t.Fatalf("expected at least 3 warnings for unknown YAML keys/sections, got %d: %v", len(warnings), warnings)
	}
}
