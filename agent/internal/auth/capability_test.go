package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genTestKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func TestParseEd25519PublicKeyBase64AndPEMFile(t *testing.T) {
	pub, _ := genTestKeyPair(t)

	// 1. Standard 32-byte base64
	b64 := base64.StdEncoding.EncodeToString(pub)
	parsed, err := ParseEd25519PublicKey(b64)
	if err != nil {
		t.Fatalf("parse base64 pubkey failed: %v", err)
	}
	if !parsed.Equal(pub) {
		t.Fatal("parsed base64 pubkey does not match original")
	}

	// 2. PEM file path
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix pubkey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pemPath := filepath.Join(t.TempDir(), "hub_ed25519.pub.pem")
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write pem file: %v", err)
	}
	parsedPEM, err := ParseEd25519PublicKey(pemPath)
	if err != nil {
		t.Fatalf("parse PEM file pubkey failed: %v", err)
	}
	if !parsedPEM.Equal(pub) {
		t.Fatal("parsed PEM pubkey does not match original")
	}

	// 3. Invalid key rejected
	if _, err := ParseEd25519PublicKey("not-a-valid-key"); err == nil {
		t.Fatal("expected invalid key spec to fail")
	}
}

func TestCapabilityVerifyReadOnlyAndTamperAndExpiry(t *testing.T) {
	pub, priv := genTestKeyPair(t)
	_, otherPriv := genTestKeyPair(t)

	b64Pub := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewCapabilityVerifier(b64Pub, "win-wks-001")
	if err != nil {
		t.Fatalf("NewCapabilityVerifier: %v", err)
	}

	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	now := baseTime
	verifier.SetClock(func() time.Time { return now })

	// 1. Valid read_only token passes
	tok, err := SignCapabilityToken(priv, CapabilityPayload{
		HostID: "win-wks-001",
		Scope:  ScopeReadOnly,
		Method: "get_host_health",
		Iat:    baseTime.Unix(),
		Exp:    baseTime.Add(60 * time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("SignCapabilityToken: %v", err)
	}
	if _, err := verifier.Verify(tok, "get_host_health", nil); err != nil {
		t.Fatalf("expected valid read_only token to verify, got: %v", err)
	}

	// 2. Method mismatch rejected
	if _, err := verifier.Verify(tok, "capture_screen", nil); err == nil {
		t.Fatal("expected method mismatch to be rejected")
	}

	// 3. Wrong signing key rejected
	badKeyTok, _ := SignCapabilityToken(otherPriv, CapabilityPayload{
		HostID: "win-wks-001",
		Scope:  ScopeReadOnly,
		Method: "get_host_health",
		Exp:    baseTime.Add(60 * time.Second).Unix(),
	})
	if _, err := verifier.Verify(badKeyTok, "get_host_health", nil); err == nil {
		t.Fatal("expected token signed by unknown key to be rejected")
	}

	// 4. Tampered payload segment rejected
	parts := strings.Split(tok, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"host_id":"win-wks-001","scope":"read_only","method":"exec_readonly_shell","exp":9999999999}`))
	tamperedTok := tamperedPayload + "." + parts[1]
	if _, err := verifier.Verify(tamperedTok, "exec_readonly_shell", nil); err == nil {
		t.Fatal("expected tampered payload token to be rejected")
	}

	// 5. Host ID mismatch rejected
	wrongHostTok, _ := SignCapabilityToken(priv, CapabilityPayload{
		HostID: "win-wks-999",
		Scope:  ScopeReadOnly,
		Method: "get_host_health",
		Exp:    baseTime.Add(60 * time.Second).Unix(),
	})
	if _, err := verifier.Verify(wrongHostTok, "get_host_health", nil); err == nil {
		t.Fatal("expected host_id mismatch to be rejected")
	}

	// 6. Expiry with ±30s clock skew
	now = baseTime.Add(85 * time.Second) // 25s past Exp (within 30s skew)
	if _, err := verifier.Verify(tok, "get_host_health", nil); err != nil {
		t.Fatalf("expected token within +30s clock skew to pass, got: %v", err)
	}
	now = baseTime.Add(95 * time.Second) // 35s past Exp (outside 30s skew)
	if _, err := verifier.Verify(tok, "get_host_health", nil); err == nil {
		t.Fatal("expected expired token beyond +30s clock skew to be rejected")
	}
}

func TestCapabilityExecApprovedCanonicalHashesAndReplayProtection(t *testing.T) {
	pub, priv := genTestKeyPair(t)
	verifier, err := NewCapabilityVerifierFromKey(pub, "win-wks-002")
	if err != nil {
		t.Fatalf("NewCapabilityVerifierFromKey: %v", err)
	}

	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	now := baseTime
	verifier.SetClock(func() time.Time { return now })

	shaHex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}

	cases := []struct {
		method    string
		params    string
		canonical string
		jti       string
	}{
		{
			method:    "runbook.exec_shell",
			params:    `{"shell":"PowerShell","command":"Restart-Service Spooler"}`,
			canonical: "exec_shell|powershell|Restart-Service Spooler",
			jti:       "jti-exec-1",
		},
		{
			method:    "runbook.restart_service",
			params:    `{"service_name":"Spooler"}`,
			canonical: "restart_service|Spooler",
			jti:       "jti-svc-1",
		},
		{
			method:    "runbook.network_repair",
			params:    `{"action":"flush_dns"}`,
			canonical: "network_repair|flush_dns",
			jti:       "jti-net-1",
		},
		{
			method:    "runbook.clear_client_cache",
			params:    `{"cache_key":"erp_cache"}`,
			canonical: "clear_client_cache|erp_cache",
			jti:       "jti-cache-1",
		},
		{
			method:    "runbook.collect_diag_bundle",
			params:    `{"ticket_id":"INC-20261218-001"}`,
			canonical: "collect_diag_bundle|INC-20261218-001",
			jti:       "jti-diag-1",
		},
	}

	for _, tc := range cases {
		wantHash := shaHex(tc.canonical)
		gotHash, err := ComputeCmdSHA256(tc.method, json.RawMessage(tc.params))
		if err != nil {
			t.Fatalf("ComputeCmdSHA256(%s): %v", tc.method, err)
		}
		if gotHash != wantHash {
			t.Fatalf("ComputeCmdSHA256(%s) = %s, want %s", tc.method, gotHash, wantHash)
		}

		tok, err := SignCapabilityToken(priv, CapabilityPayload{
			HostID:    "win-wks-002",
			Scope:     ScopeExecApproved,
			Method:    tc.method,
			CmdSHA256: wantHash,
			JTI:       tc.jti,
			Exp:       baseTime.Add(120 * time.Second).Unix(),
		})
		if err != nil {
			t.Fatalf("SignCapabilityToken(%s): %v", tc.method, err)
		}

		// First verification succeeds
		if _, err := verifier.Verify(tok, tc.method, json.RawMessage(tc.params)); err != nil {
			t.Fatalf("expected valid exec_approved token for %s to verify, got: %v", tc.method, err)
		}

		// Replay with same JTI MUST be rejected
		if _, err := verifier.Verify(tok, tc.method, json.RawMessage(tc.params)); err == nil || !strings.Contains(err.Error(), "replayed") {
			t.Fatalf("expected JTI replay for %s to be rejected, got: %v", tc.method, err)
		}
	}

	// Parameter tampering (cmd_sha256 mismatch) MUST be rejected
	shellHash := shaHex("exec_shell|sh|echo approved")
	tok, _ := SignCapabilityToken(priv, CapabilityPayload{
		HostID:    "win-wks-002",
		Scope:     ScopeExecApproved,
		Method:    "runbook.exec_shell",
		CmdSHA256: shellHash,
		JTI:       "jti-tamper-check",
		Exp:       baseTime.Add(120 * time.Second).Unix(),
	})
	if _, err := verifier.Verify(tok, "runbook.exec_shell", json.RawMessage(`{"shell":"sh","command":"echo tampered"}`)); err == nil {
		t.Fatal("expected cmd_sha256 mismatch to be rejected")
	}

	// Read-only scope cannot invoke runbook method
	roTok, _ := SignCapabilityToken(priv, CapabilityPayload{
		HostID: "win-wks-002",
		Scope:  ScopeReadOnly,
		Method: "runbook.exec_shell",
		Exp:    baseTime.Add(120 * time.Second).Unix(),
	})
	if _, err := verifier.Verify(roTok, "runbook.exec_shell", json.RawMessage(`{"shell":"sh","command":"echo hi"}`)); err == nil {
		t.Fatal("expected read_only scope to be rejected for runbook.exec_shell")
	}

	// Prune expired JTIs after expiry + clock skew
	now = baseTime.Add(200 * time.Second)
	if remaining := verifier.PruneExpiredJTIs(); remaining != 0 {
		t.Fatalf("expected 0 remaining JTIs after expiry pruning, got %d", remaining)
	}
}
