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

type testDiagErr string

func (e testDiagErr) Error() string { return string(e) }

func TestLocalControlDiagRequestEndpointAndCSRF(t *testing.T) {
	const bindAddr = "127.0.0.1:19876"
	mgr := NewSessionManager(15*time.Minute, nil)
	handler := mgr.LocalControlHandlerForAddr(bindAddr)

	// 1. GET / includes one-click AI diagnosis card and CSRF token with strict CSP
	getReq := httptest.NewRequest(http.MethodGet, "/", nil)
	getReq.Host = bindAddr
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /, got %d", getRec.Code)
	}
	bodyHTML := getRec.Body.String()
	if !strings.Contains(bodyHTML, "一键 AI 诊断 / 报障") || !strings.Contains(bodyHTML, `id="btn-diag"`) || !strings.Contains(bodyHTML, `id="diag-symptom"`) {
		t.Fatalf("expected GET / HTML to render one-click AI diagnosis card")
	}
	csrfToken := getRec.Header().Get("X-CSRF-Token")
	if csrfToken == "" {
		t.Fatal("missing X-CSRF-Token header on GET /")
	}

	var called bool
	var gotSymptom, gotReporter string
	mgr.SetDiagRequestHandler(func(ctx context.Context, symptom, reporter string) (string, error) {
		called = true
		gotSymptom = symptom
		gotReporter = reporter
		return "diag-10086", nil
	})

	// 2. CSRF protection: missing/invalid X-CSRF-Token must be blocked with 403
	badCSRFReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"ERP 点击保存无响应"}`))
	badCSRFReq.Host = bindAddr
	badCSRFReq.Header.Set("Content-Type", "application/json")
	badCSRFReq.Header.Set("Origin", "http://"+bindAddr)
	badCSRFReq.Header.Set("X-CSRF-Token", "invalid-csrf")
	badCSRFRec := httptest.NewRecorder()
	handler.ServeHTTP(badCSRFRec, badCSRFReq)
	if badCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid CSRF token on /api/diag/request, got %d", badCSRFRec.Code)
	}
	if called {
		t.Fatal("diag handler must not be called when CSRF validation fails")
	}

	// 3. Origin protection: cross-origin request must be blocked with 403
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"ERP 点击保存无响应"}`))
	badOriginReq.Host = bindAddr
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", "http://evil.attacker.lan")
	badOriginReq.Header.Set("X-CSRF-Token", csrfToken)
	badOriginRec := httptest.NewRecorder()
	handler.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forbidden Origin on /api/diag/request, got %d", badOriginRec.Code)
	}

	// 4. Content-Type protection: non-JSON must return 415
	badCTReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"ERP 点击保存无响应"}`))
	badCTReq.Host = bindAddr
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTReq.Header.Set("X-CSRF-Token", csrfToken)
	badCTRec := httptest.NewRecorder()
	handler.ServeHTTP(badCTRec, badCTReq)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for non-JSON Content-Type on /api/diag/request, got %d", badCTRec.Code)
	}

	// 5. Empty symptom must return 400
	emptySymptomReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"   "}`))
	emptySymptomReq.Host = bindAddr
	emptySymptomReq.Header.Set("Content-Type", "application/json")
	emptySymptomReq.Header.Set("X-CSRF-Token", csrfToken)
	emptySymptomRec := httptest.NewRecorder()
	handler.ServeHTTP(emptySymptomRec, emptySymptomReq)
	if emptySymptomRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty symptom, got %d", emptySymptomRec.Code)
	}

	// 6. Valid POST /api/diag/request invokes handler and returns ticket_id
	okReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"ERP 点击保存无响应","reporter":"lisi"}`))
	okReq.Host = bindAddr
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Origin", "http://"+bindAddr)
	okReq.Header.Set("X-CSRF-Token", csrfToken)
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid /api/diag/request, got %d: %s", okRec.Code, okRec.Body.String())
	}
	if !called || gotSymptom != "ERP 点击保存无响应" || gotReporter != "lisi" {
		t.Fatalf("unexpected callback args: called=%v symptom=%q reporter=%q", called, gotSymptom, gotReporter)
	}
	var okResp map[string]interface{}
	if err := json.Unmarshal(okRec.Body.Bytes(), &okResp); err != nil {
		t.Fatalf("unmarshal /api/diag/request response: %v", err)
	}
	if okResp["ok"] != true || okResp["ticket_id"] != "diag-10086" {
		t.Fatalf("unexpected /api/diag/request response: %v", okResp)
	}
	if msg, _ := okResp["message"].(string); !strings.Contains(msg, "diag-10086") {
		t.Fatalf("expected response message to include ticket_id, got %q", msg)
	}

	// 7. Handler error returns 502 Bad Gateway
	mgr.SetDiagRequestHandler(func(ctx context.Context, symptom, reporter string) (string, error) {
		return "", testDiagErr("hub websocket is not connected")
	})
	errReq := httptest.NewRequest(http.MethodPost, "/api/diag/request", bytes.NewBufferString(`{"symptom":"网络中断"}`))
	errReq.Host = bindAddr
	errReq.Header.Set("Content-Type", "application/json")
	errReq.Header.Set("Origin", "http://"+bindAddr)
	errReq.Header.Set("X-CSRF-Token", csrfToken)
	errRec := httptest.NewRecorder()
	handler.ServeHTTP(errRec, errReq)
	if errRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when diag handler fails, got %d: %s", errRec.Code, errRec.Body.String())
	}
}
