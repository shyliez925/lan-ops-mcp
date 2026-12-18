package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionGrantValidateRevokeAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var events []UpdateEvent
	mgr := NewSessionManager(15*time.Minute, func(ev UpdateEvent) {
		events = append(events, ev)
	})
	mgr.SetClock(func() time.Time { return now })

	if mgr.Validate("any-token") {
		t.Fatal("expected Validate to fail before Grant")
	}

	snap, err := mgr.Grant("zhangsan", 15*time.Minute)
	if err != nil {
		t.Fatalf("Grant failed: %v", err)
	}
	if !snap.Authorized || snap.SessionToken == "" || snap.User != "zhangsan" {
		t.Fatalf("unexpected snapshot after Grant: %+v", snap)
	}
	if !strings.HasPrefix(snap.SessionHint(), snap.SessionToken[:4]) || !strings.HasSuffix(snap.SessionHint(), "****") {
		t.Fatalf("unexpected session hint: %q", snap.SessionHint())
	}
	if !mgr.Validate(snap.SessionToken) {
		t.Fatal("expected valid token to pass Validate")
	}
	if mgr.Validate("wrong-token") {
		t.Fatal("expected wrong token to be rejected")
	}

	// Advance 14m59s: still valid
	now = now.Add(14*time.Minute + 59*time.Second)
	if !mgr.Validate(snap.SessionToken) {
		t.Fatal("expected token to remain valid before 15m TTL")
	}

	// Advance past 15m TTL: expired and rejected
	now = now.Add(2 * time.Second)
	if mgr.Validate(snap.SessionToken) {
		t.Fatal("expected expired token to be rejected")
	}
	if mgr.Status().Authorized {
		t.Fatal("expected Status.Authorized to be false after expiration")
	}

	// Grant again and revoke immediately
	snap2, err := mgr.Grant("lisi", 0)
	if err != nil {
		t.Fatalf("second Grant failed: %v", err)
	}
	if !mgr.Validate(snap2.SessionToken) {
		t.Fatal("expected second token to be valid")
	}
	mgr.Revoke()
	if mgr.Validate(snap2.SessionToken) {
		t.Fatal("expected revoked token to be rejected immediately")
	}

	if len(events) != 3 || events[0].Action != "grant" || events[1].Action != "grant" || events[2].Action != "revoke" {
		t.Fatalf("unexpected callback events: %+v", events)
	}
}

func TestLocalControlServerSecurityHeadersHostCSRFOriginAndRedaction(t *testing.T) {
	mgr := NewSessionManager(15*time.Minute, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Must reject non-loopback addresses
	if _, _, err := mgr.StartLocalControlServer(ctx, "0.0.0.0:19876"); err == nil {
		t.Fatal("expected non-loopback address 0.0.0.0 to be rejected")
	}

	const bindAddr = "127.0.0.1:19876"
	handler := mgr.LocalControlHandlerForAddr(bindAddr)

	// 1. DNS Rebinding protection: wrong Host header MUST return 403
	badHostReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	badHostReq.Host = "evil.attacker.com:19876"
	badHostRec := httptest.NewRecorder()
	handler.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Host header, got %d", badHostRec.Code)
	}
	if badHostRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY on 403 response")
	}

	// 2. GET / returns HTML with security headers and CSRF token
	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.Host = bindAddr
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /, got %d", getRec.Code)
	}
	if getRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY, got %q", getRec.Header().Get("X-Frame-Options"))
	}
	if getRec.Header().Get("Content-Security-Policy") != "default-src 'self'; frame-ancestors 'none'" {
		t.Fatalf("unexpected CSP header: %q", getRec.Header().Get("Content-Security-Policy"))
	}
	csrfToken := getRec.Header().Get("X-CSRF-Token")
	if csrfToken == "" || !strings.Contains(getRec.Body.String(), csrfToken) {
		t.Fatalf("expected CSRF token in GET / header and HTML meta tag")
	}

	// 3. POST /api/grant without Content-Type: application/json -> 415
	noCTReq := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{}`))
	noCTReq.Host = bindAddr
	noCTReq.Header.Set("X-CSRF-Token", csrfToken)
	noCTRec := httptest.NewRecorder()
	handler.ServeHTTP(noCTRec, noCTReq)
	if noCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for missing Content-Type, got %d", noCTRec.Code)
	}

	// 4. POST /api/grant with evil Origin -> 403
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{}`))
	badOriginReq.Host = bindAddr
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", "http://evil.com")
	badOriginReq.Header.Set("X-CSRF-Token", csrfToken)
	badOriginRec := httptest.NewRecorder()
	handler.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Origin, got %d", badOriginRec.Code)
	}

	// 5. POST /api/grant without/wrong X-CSRF-Token -> 403
	badCSRFReq := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{}`))
	badCSRFReq.Host = bindAddr
	badCSRFReq.Header.Set("Content-Type", "application/json")
	badCSRFReq.Header.Set("Origin", "http://"+bindAddr)
	badCSRFReq.Header.Set("X-CSRF-Token", "wrong-token")
	badCSRFRec := httptest.NewRecorder()
	handler.ServeHTTP(badCSRFRec, badCSRFReq)
	if badCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad CSRF token, got %d", badCSRFRec.Code)
	}

	// 6. POST /api/grant with malformed JSON -> 400
	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{"user":`))
	badJSONReq.Host = bindAddr
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONReq.Header.Set("X-CSRF-Token", csrfToken)
	badJSONRec := httptest.NewRecorder()
	handler.ServeHTTP(badJSONRec, badJSONReq)
	if badJSONRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %d", badJSONRec.Code)
	}

	// 7. Valid POST /api/grant succeeds and hides plaintext token
	grantReq := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{"user":"emp01","duration_minutes":15}`))
	grantReq.Host = bindAddr
	grantReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	grantReq.Header.Set("Origin", "http://"+bindAddr)
	grantReq.Header.Set("X-CSRF-Token", csrfToken)
	grantRec := httptest.NewRecorder()
	handler.ServeHTTP(grantRec, grantReq)
	if grantRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid /api/grant, got %d: %s", grantRec.Code, grantRec.Body.String())
	}
	var grantResp map[string]interface{}
	if err := json.Unmarshal(grantRec.Body.Bytes(), &grantResp); err != nil {
		t.Fatalf("unmarshal grant response: %v", err)
	}
	if _, leaked := grantResp["session_token"]; leaked {
		t.Fatalf("plaintext session_token leaked in /api/grant: %v", grantResp)
	}
	if _, leaked := grantResp["session_id"]; leaked {
		t.Fatalf("plaintext session_id leaked in /api/grant: %v", grantResp)
	}

	// 8. GET /api/status hides plaintext token and exposes session_hint
	statusReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	statusReq.Host = bindAddr
	statusRec := httptest.NewRecorder()
	handler.ServeHTTP(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/status, got %d", statusRec.Code)
	}
	var statusResp map[string]interface{}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("unmarshal status response: %v", err)
	}
	if _, leaked := statusResp["session_token"]; leaked {
		t.Fatalf("plaintext session_token leaked in /api/status: %v", statusResp)
	}
	if _, leaked := statusResp["session_id"]; leaked {
		t.Fatalf("plaintext session_id leaked in /api/status: %v", statusResp)
	}
	hint, _ := statusResp["session_hint"].(string)
	snap := mgr.Status()
	if hint != snap.SessionHint() || len(hint) != 8 {
		t.Fatalf("unexpected session_hint in /api/status: got %q, want %q", hint, snap.SessionHint())
	}

	// 9. Valid POST /api/ocr/confirm and POST /api/revoke
	ocrReq := httptest.NewRequest(http.MethodPost, "/api/ocr/confirm", bytes.NewBufferString(`{}`))
	ocrReq.Host = bindAddr
	ocrReq.Header.Set("Content-Type", "application/json")
	ocrReq.Header.Set("X-CSRF-Token", csrfToken)
	ocrRec := httptest.NewRecorder()
	handler.ServeHTTP(ocrRec, ocrReq)
	if ocrRec.Code != http.StatusOK || !mgr.HasOCRConfirmation() {
		t.Fatalf("expected /api/ocr/confirm to succeed, code=%d", ocrRec.Code)
	}

	revReq := httptest.NewRequest(http.MethodPost, "/api/revoke", bytes.NewBufferString(`{}`))
	revReq.Host = bindAddr
	revReq.Header.Set("Content-Type", "application/json")
	revReq.Header.Set("X-CSRF-Token", csrfToken)
	revRec := httptest.NewRecorder()
	handler.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/revoke, got %d", revRec.Code)
	}
	if mgr.Status().Authorized {
		t.Fatal("expected session to be revoked after /api/revoke")
	}
}
