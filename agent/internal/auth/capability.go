package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// ScopeReadOnly authorizes read-only diagnostic RPC methods.
	ScopeReadOnly = "read_only"
	// ScopeExecApproved authorizes IT-approved write / runbook RPC methods.
	ScopeExecApproved = "exec_approved"

	// DefaultClockSkew is the allowed clock skew (±30s) when validating token expiry.
	DefaultClockSkew = 30 * time.Second
	jtiPruneInterval = 60 * time.Second
)

// CapabilityPayload is the JSON payload embedded in a Hub-signed Ed25519 capability token.
type CapabilityPayload struct {
	HostID    string `json:"host_id"`
	Scope     string `json:"scope"`
	Method    string `json:"method"`
	CmdSHA256 string `json:"cmd_sha256,omitempty"`
	JTI       string `json:"jti,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Exp       int64  `json:"exp"`
}

// CapabilityVerifier validates Hub-issued Ed25519 capability tokens and enforces
// single-use JTI replay protection for approved write/runbook calls.
type CapabilityVerifier struct {
	pubKey    ed25519.PublicKey
	hostID    string
	clockSkew time.Duration
	nowFunc   func() time.Time

	mu        sync.Mutex
	usedJTI   map[string]time.Time
	lastPrune time.Time
}

// ParseEd25519PublicKey loads an Ed25519 public key from either:
//   - a file path containing a PEM-encoded PKIX public key (or base64 key)
//   - an inline PEM-encoded PKIX public key
//   - a 32-byte raw public key encoded with standard base64 (or raw base64 / base64url)
func ParseEd25519PublicKey(spec string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("empty Ed25519 public key")
	}

	// Check if spec points to an existing file on disk.
	if !strings.Contains(trimmed, "\n") && !strings.Contains(trimmed, "-----BEGIN ") {
		if st, err := os.Stat(trimmed); err == nil && !st.IsDir() {
			raw, readErr := os.ReadFile(trimmed)
			if readErr != nil {
				return nil, fmt.Errorf("read Ed25519 public key file %q: %w", trimmed, readErr)
			}
			trimmed = strings.TrimSpace(string(raw))
		}
	}

	if strings.Contains(trimmed, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("invalid PEM block for Ed25519 public key")
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX Ed25519 public key: %w", err)
		}
		pub, ok := pubAny.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PEM public key is %T, expected ed25519.PublicKey", pubAny)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key size: %d", len(pub))
		}
		return pub, nil
	}

	// Try standard base64, then unpadded standard base64, then raw URL base64.
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		decoded, err := enc.DecodeString(trimmed)
		if err == nil && len(decoded) == ed25519.PublicKeySize {
			return ed25519.PublicKey(decoded), nil
		}
	}

	return nil, errors.New("invalid Ed25519 public key: expected 32-byte base64 or PEM file/content")
}

// NewCapabilityVerifier creates a CapabilityVerifier from a key specification (base64 or PEM path)
// and the local Agent's host_id.
func NewCapabilityVerifier(pubKeySpec string, hostID string) (*CapabilityVerifier, error) {
	pub, err := ParseEd25519PublicKey(pubKeySpec)
	if err != nil {
		return nil, err
	}
	return NewCapabilityVerifierFromKey(pub, hostID)
}

// NewCapabilityVerifierFromKey creates a CapabilityVerifier from a parsed ed25519.PublicKey.
func NewCapabilityVerifierFromKey(pubKey ed25519.PublicKey, hostID string) (*CapabilityVerifier, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key size: %d", len(pubKey))
	}
	hostID = strings.TrimSpace(hostID)
	if hostID == "" {
		return nil, errors.New("host_id is required for capability verifier")
	}
	copied := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(copied, pubKey)
	return &CapabilityVerifier{
		pubKey:    copied,
		hostID:    hostID,
		clockSkew: DefaultClockSkew,
		nowFunc:   time.Now,
		usedJTI:   make(map[string]time.Time),
	}, nil
}

// SetClock overrides the time source (intended for deterministic unit tests).
func (v *CapabilityVerifier) SetClock(fn func() time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if fn != nil {
		v.nowFunc = fn
	}
}

// SignCapabilityToken creates a signed capability token in `<b64url(payload_json)>.<b64url(ed25519_sig)>` format.
func SignCapabilityToken(privKey ed25519.PrivateKey, payload CapabilityPayload) (string, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid Ed25519 private key size: %d", len(privKey))
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal capability payload: %w", err)
	}
	segPayload := base64.RawURLEncoding.EncodeToString(rawPayload)
	sig := ed25519.Sign(privKey, []byte(segPayload))
	segSig := base64.RawURLEncoding.EncodeToString(sig)
	return segPayload + "." + segSig, nil
}

// IsWriteMethod returns true if the RPC method is a runbook / mutating operation
// that requires an `exec_approved` capability token with canonical cmd_sha256 & JTI replay protection.
func IsWriteMethod(method string) bool {
	if strings.HasPrefix(method, "runbook.") {
		return true
	}
	switch method {
	case "exec_shell", "restart_service", "network_repair", "clear_client_cache", "collect_diag_bundle":
		return true
	default:
		return false
	}
}

// ComputeCmdSHA256 computes the canonical SHA-256 hex digest for write/runbook RPC parameters,
// matching the Hub's signing specification.
func ComputeCmdSHA256(method string, rawParams json.RawMessage) (string, error) {
	rbMethod := strings.TrimPrefix(strings.TrimSpace(method), "runbook.")
	var params map[string]interface{}
	if len(rawParams) > 0 && string(rawParams) != "null" {
		if err := json.Unmarshal(rawParams, &params); err != nil {
			return "", fmt.Errorf("invalid rpc params json: %w", err)
		}
	}
	if params == nil {
		params = map[string]interface{}{}
	}

	getStr := func(keys ...string) string {
		for _, k := range keys {
			if val, ok := params[k]; ok && val != nil {
				if s, ok := val.(string); ok {
					return s
				}
			}
		}
		return ""
	}

	var canonical string
	switch rbMethod {
	case "exec_shell":
		shell := strings.ToLower(strings.TrimSpace(getStr("shell")))
		command := getStr("command")
		canonical = "exec_shell|" + shell + "|" + command
	case "restart_service":
		serviceName := getStr("service_name", "service_id")
		canonical = "restart_service|" + serviceName
	case "network_repair":
		action := getStr("action")
		canonical = "network_repair|" + action
	case "clear_client_cache":
		cacheKey := getStr("cache_key", "app_id")
		canonical = "clear_client_cache|" + cacheKey
	case "collect_diag_bundle":
		ticketID := getStr("ticket_id")
		canonical = "collect_diag_bundle|" + ticketID
	default:
		return "", fmt.Errorf("unsupported write method for cmd_sha256: %s", method)
	}

	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}

// Verify checks the Ed25519 signature, host_id binding, expiration (±30s skew),
// scope/method match, and (for write/runbook methods) canonical cmd_sha256 and single-use JTI.
func (v *CapabilityVerifier) Verify(token string, method string, rawParams json.RawMessage) (*CapabilityPayload, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("capability_token_missing")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("capability_token_malformed")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("capability_invalid_signature_encoding")
	}

	// Signature is verified over the raw ASCII bytes of `<b64url(payload_json)>`.
	if !ed25519.Verify(v.pubKey, []byte(parts[0]), sig) {
		return nil, errors.New("capability_invalid_signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("capability_invalid_payload_encoding")
	}

	var payload CapabilityPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, errors.New("capability_invalid_payload_json")
	}

	if subtle.ConstantTimeCompare([]byte(payload.HostID), []byte(v.hostID)) != 1 {
		return nil, errors.New("capability_host_id_mismatch")
	}

	now := v.nowFunc()
	skewSec := int64(v.clockSkew.Seconds())
	if payload.Exp <= 0 || now.Unix() > payload.Exp+skewSec {
		return nil, errors.New("capability_token_expired")
	}
	if payload.Iat > 0 && payload.Iat > now.Unix()+skewSec {
		return nil, errors.New("capability_token_not_yet_valid")
	}

	if payload.Method != method {
		return nil, errors.New("capability_method_mismatch")
	}

	if IsWriteMethod(method) {
		if payload.Scope != ScopeExecApproved {
			return nil, errors.New("capability_scope_denied: exec_approved required")
		}
		if strings.TrimSpace(payload.CmdSHA256) == "" {
			return nil, errors.New("capability_cmd_sha256_missing")
		}
		expectedHash, err := ComputeCmdSHA256(method, rawParams)
		if err != nil {
			return nil, fmt.Errorf("capability_cmd_hash_error: %w", err)
		}
		gotHash := strings.ToLower(strings.TrimSpace(payload.CmdSHA256))
		if len(gotHash) != len(expectedHash) || subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
			return nil, errors.New("capability_cmd_sha256_mismatch")
		}
		jti := strings.TrimSpace(payload.JTI)
		if jti == "" {
			return nil, errors.New("capability_jti_missing")
		}
		if err := v.consumeJTI(jti, time.Unix(payload.Exp, 0).Add(v.clockSkew), now); err != nil {
			return nil, err
		}
	} else {
		if payload.Scope != ScopeReadOnly {
			return nil, errors.New("capability_scope_denied: read_only required")
		}
	}

	return &payload, nil
}

func (v *CapabilityVerifier) consumeJTI(jti string, expiresAt time.Time, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if len(v.usedJTI) > 0 && (now.Sub(v.lastPrune) >= jtiPruneInterval || len(v.usedJTI) > 1000) {
		for k, exp := range v.usedJTI {
			if !now.Before(exp) {
				delete(v.usedJTI, k)
			}
		}
		v.lastPrune = now
	}

	if _, exists := v.usedJTI[jti]; exists {
		return errors.New("capability_jti_replayed")
	}
	v.usedJTI[jti] = expiresAt
	return nil
}

// PruneExpiredJTIs removes expired entries from the in-memory JTI replay table and returns the remaining count.
func (v *CapabilityVerifier) PruneExpiredJTIs() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFunc()
	for k, exp := range v.usedJTI {
		if !now.Before(exp) {
			delete(v.usedJTI, k)
		}
	}
	v.lastPrune = now
	return len(v.usedJTI)
}
