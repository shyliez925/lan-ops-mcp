package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestLocalControlServerLoopbackOnly(t *testing.T) {
	mgr := NewSessionManager(15*time.Minute, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Must reject non-loopback addresses
	if _, _, err := mgr.StartLocalControlServer(ctx, "0.0.0.0:19876"); err == nil {
		t.Fatal("expected non-loopback address 0.0.0.0 to be rejected")
	}

	// Test HTTP endpoints via httptest
	handler := mgr.LocalControlHandler()

	// Grant via POST /api/grant
	req := httptest.NewRequest(http.MethodPost, "/api/grant", bytes.NewBufferString(`{"user":"emp01","duration_minutes":15}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/grant, got %d", rec.Code)
	}
	var grantResp map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &grantResp); err != nil {
		t.Fatalf("unmarshal grant response: %v", err)
	}
	tok, _ := grantResp["session_token"].(string)
	if tok == "" || !mgr.Validate(tok) {
		t.Fatalf("expected valid token from /api/grant, got %q", tok)
	}

	// Revoke via POST /api/revoke
	req2 := httptest.NewRequest(http.MethodPost, "/api/revoke", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/revoke, got %d", rec2.Code)
	}
	if mgr.Validate(tok) {
		t.Fatal("expected token to be invalidated after /api/revoke")
	}
}
