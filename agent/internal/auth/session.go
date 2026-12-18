package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultSessionTTL = 15 * time.Minute
	MaxSessionTTL     = 60 * time.Minute
	maxLocalBodyBytes = 1 << 20 // 1MB
)

// SessionSnapshot represents an immutable view of the current authorization state.
type SessionSnapshot struct {
	Authorized   bool      `json:"authorized"`
	SessionToken string    `json:"-"`
	ExpiresAt    time.Time `json:"expires_at"`
	User         string    `json:"user"`
}

// ExpiresAtRFC3339 returns the expiration timestamp formatted in RFC3339, or empty string if unauthorized.
func (s SessionSnapshot) ExpiresAtRFC3339() string {
	if !s.Authorized || s.ExpiresAt.IsZero() {
		return ""
	}
	return s.ExpiresAt.UTC().Format(time.RFC3339)
}

// SessionHint returns a masked 4-character prefix fingerprint of the session token/id.
func (s SessionSnapshot) SessionHint() string {
	return MaskSessionHint(s.SessionToken)
}

// MaskSessionHint returns the first 4 characters of a session identifier followed by "****".
func MaskSessionHint(token string) string {
	if token == "" {
		return ""
	}
	if len(token) <= 4 {
		return token + "****"
	}
	return token[:4] + "****"
}

// UpdateEvent is emitted whenever an employee grants or revokes authorization locally.
type UpdateEvent struct {
	Action       string // "grant" or "revoke"
	SessionToken string
	ExpiresAt    time.Time
	User         string
}

// SessionManager provides thread-safe temporary employee authorization management.
type SessionManager struct {
	mu           sync.RWMutex
	defaultTTL   time.Duration
	nowFunc      func() time.Time
	authorized   bool
	token        string
	expiresAt    time.Time
	user         string
	ocrConfirmed bool
	csrfToken    string
	onChange     func(UpdateEvent)
}

// NewSessionManager creates a new SessionManager with the given default TTL.
func NewSessionManager(defaultTTL time.Duration, onChange func(UpdateEvent)) *SessionManager {
	if defaultTTL <= 0 {
		defaultTTL = DefaultSessionTTL
	}
	csrf, _ := generateToken(32)
	return &SessionManager{
		defaultTTL: defaultTTL,
		nowFunc:    time.Now,
		csrfToken:  csrf,
		onChange:   onChange,
	}
}

// CSRFToken returns the session-scoped random CSRF token for local control requests.
func (m *SessionManager) CSRFToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.csrfToken == "" {
		m.csrfToken, _ = generateToken(32)
	}
	return m.csrfToken
}

// SetClock overrides the clock function (intended for deterministic unit tests).
func (m *SessionManager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.nowFunc = fn
	}
}

// SetOnChange registers or replaces the state change callback.
func (m *SessionManager) SetOnChange(fn func(UpdateEvent)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

// Grant enables temporary remote ops authorization for the specified user and duration.
func (m *SessionManager) Grant(user string, duration time.Duration) (SessionSnapshot, error) {
	if user == "" {
		user = "local-employee"
	}
	if duration <= 0 {
		duration = m.defaultTTL
	}
	if duration > MaxSessionTTL {
		duration = MaxSessionTTL
	}

	token, err := generateToken(32)
	if err != nil {
		return SessionSnapshot{}, fmt.Errorf("generate session token: %w", err)
	}

	m.mu.Lock()
	now := m.nowFunc()
	m.authorized = true
	m.token = token
	m.expiresAt = now.Add(duration)
	m.user = user
	snap := SessionSnapshot{
		Authorized:   true,
		SessionToken: m.token,
		ExpiresAt:    m.expiresAt,
		User:         m.user,
	}
	cb := m.onChange
	m.mu.Unlock()

	if cb != nil {
		cb(UpdateEvent{
			Action:       "grant",
			SessionToken: snap.SessionToken,
			ExpiresAt:    snap.ExpiresAt,
			User:         snap.User,
		})
	}
	return snap, nil
}

// Revoke immediately terminates the active authorization session.
func (m *SessionManager) Revoke() SessionSnapshot {
	m.mu.Lock()
	prevUser := m.user
	m.authorized = false
	m.token = ""
	m.expiresAt = time.Time{}
	m.ocrConfirmed = false
	cb := m.onChange
	m.mu.Unlock()

	if cb != nil {
		cb(UpdateEvent{
			Action:       "revoke",
			SessionToken: "",
			ExpiresAt:    time.Time{},
			User:         prevUser,
		})
	}
	return SessionSnapshot{}
}

// Validate checks whether the provided session ID/token matches the active, unexpired session
// using constant-time comparison.
func (m *SessionManager) Validate(token string) bool {
	if token == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.authorized || m.token == "" {
		return false
	}
	if !m.nowFunc().Before(m.expiresAt) {
		m.authorized = false
		m.token = ""
		m.expiresAt = time.Time{}
		m.ocrConfirmed = false
		return false
	}
	return subtle.ConstantTimeCompare([]byte(m.token), []byte(token)) == 1
}

// Status returns the current session snapshot, clearing state if expired.
func (m *SessionManager) Status() SessionSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.authorized && !m.nowFunc().Before(m.expiresAt) {
		m.authorized = false
		m.token = ""
		m.expiresAt = time.Time{}
		m.ocrConfirmed = false
	}
	return SessionSnapshot{
		Authorized:   m.authorized,
		SessionToken: m.token,
		ExpiresAt:    m.expiresAt,
		User:         m.user,
	}
}

// SetOCRConfirmed sets the secondary terminal confirmation flag for window OCR capture.
func (m *SessionManager) SetOCRConfirmed(confirmed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ocrConfirmed = confirmed
}

// HasOCRConfirmation returns whether a local OCR confirmation is currently pending without consuming it.
func (m *SessionManager) HasOCRConfirmation() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ocrConfirmed
}

// ConsumeOCRConfirmation atomically checks and resets the one-time OCR confirmation flag.
func (m *SessionManager) ConsumeOCRConfirmation() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ocrConfirmed {
		return false
	}
	m.ocrConfirmed = false
	return true
}

func generateToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// LocalControlHandler returns an http.Handler bound to the default loopback host 127.0.0.1:19876.
func (m *SessionManager) LocalControlHandler() http.Handler {
	return m.LocalControlHandlerForAddr("127.0.0.1:19876")
}

// LocalControlHandlerForAddr returns an http.Handler for the local tray/employee control UI and API
// with strict Host, Origin, Content-Type, CSRF, and Frame-ancestors protections.
func (m *SessionManager) LocalControlHandlerForAddr(bindAddr string) http.Handler {
	if bindAddr == "" {
		bindAddr = "127.0.0.1:19876"
	}
	expectedOrigin := "http://" + bindAddr

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		csrf := m.CSRFToken()
		w.Header().Set("X-CSRF-Token", csrf)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := strings.ReplaceAll(localControlHTMLTemplate, "{{CSRF_TOKEN}}", html.EscapeString(csrf))
		_, _ = w.Write([]byte(page))
	})

	mux.HandleFunc("/app.css", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte(localControlCSS))
	})

	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(localControlJS))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		snap := m.Status()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"authorized":   snap.Authorized,
			"expires_at":   snap.ExpiresAtRFC3339(),
			"user":         snap.User,
			"session_hint": snap.SessionHint(),
		})
	})

	validatePostRequest := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "method_not_allowed"})
			return false
		}
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if !strings.HasPrefix(ct, "application/json") {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]interface{}{"ok": false, "error": "content_type_must_be_application_json"})
			return false
		}
		origin := r.Header.Get("Origin")
		if origin != "" && origin != expectedOrigin {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "forbidden_origin"})
			return false
		}
		gotCSRF := r.Header.Get("X-CSRF-Token")
		wantCSRF := m.CSRFToken()
		if gotCSRF == "" || wantCSRF == "" || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(wantCSRF)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{"ok": false, "error": "invalid_csrf_token"})
			return false
		}
		return true
	}

	mux.HandleFunc("/api/grant", func(w http.ResponseWriter, r *http.Request) {
		if !validatePostRequest(w, r) {
			return
		}
		var req struct {
			User            string `json:"user"`
			DurationMinutes int    `json:"duration_minutes"`
		}
		if err := decodeStrictJSON(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid_json: " + err.Error()})
			return
		}
		dur := time.Duration(req.DurationMinutes) * time.Minute
		snap, err := m.Grant(req.User, dur)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":           true,
			"authorized":   snap.Authorized,
			"expires_at":   snap.ExpiresAtRFC3339(),
			"user":         snap.User,
			"session_hint": snap.SessionHint(),
		})
	})

	mux.HandleFunc("/api/revoke", func(w http.ResponseWriter, r *http.Request) {
		if !validatePostRequest(w, r) {
			return
		}
		var req struct{}
		if err := decodeStrictJSON(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid_json: " + err.Error()})
			return
		}
		m.Revoke()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":         true,
			"authorized": false,
		})
	})

	mux.HandleFunc("/api/ocr/confirm", func(w http.ResponseWriter, r *http.Request) {
		if !validatePostRequest(w, r) {
			return
		}
		var req struct{}
		if err := decodeStrictJSON(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "invalid_json: " + err.Error()})
			return
		}
		m.SetOCRConfirmed(true)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":            true,
			"ocr_confirmed": true,
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Mandatory clickjacking / framing & CSP headers on every response.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")

		// Strict Host header validation to prevent DNS rebinding attacks.
		if r.Host != bindAddr {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"ok":    false,
				"error": "forbidden_host",
			})
			return
		}

		mux.ServeHTTP(w, r)
	})
}

func decodeStrictJSON(body io.Reader, dst interface{}) error {
	if body == nil {
		return errors.New("request body is required")
	}
	dec := json.NewDecoder(io.LimitReader(body, maxLocalBodyBytes))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

// StartLocalControlServer starts the loopback-only HTTP control server (e.g., 127.0.0.1:19876).
// Non-loopback bind addresses are strictly rejected.
func (m *SessionManager) StartLocalControlServer(ctx context.Context, addr string) (*http.Server, net.Listener, error) {
	if addr == "" {
		addr = "127.0.0.1:19876"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid local control addr %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, nil, errors.New("local control server must bind to a loopback address (e.g. 127.0.0.1:19876)")
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen local control %q: %w", addr, err)
	}

	actualAddr := ln.Addr().String()
	srv := &http.Server{
		Handler:           m.LocalControlHandlerForAddr(actualAddr),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	go func() {
		_ = srv.Serve(ln)
	}()

	return srv, ln, nil
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

const localControlCSS = `body{font-family:sans-serif;max-width:460px;margin:40px auto;padding:16px}
button{padding:10px 16px;margin:6px 4px;cursor:pointer}
.grant{background:#16a34a;color:#fff;border:none}
.revoke{background:#dc2626;color:#fff;border:none}
pre{background:#f3f4f6;padding:12px;overflow:auto}
`

const localControlJS = `(function(){
  const meta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = meta ? meta.getAttribute('content') : '';
  async function refresh(){
    const r = await fetch('/api/status');
    document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
  }
  async function act(p){
    await fetch(p, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken
      },
      body: '{}'
    });
    await refresh();
  }
  document.getElementById('btn-grant').addEventListener('click', function(){ act('/api/grant'); });
  document.getElementById('btn-revoke').addEventListener('click', function(){ act('/api/revoke'); });
  document.getElementById('btn-ocr').addEventListener('click', function(){ act('/api/ocr/confirm'); });
  refresh();
})();
`

const localControlHTMLTemplate = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="csrf-token" content="{{CSRF_TOKEN}}">
<title>Ops-Agent 本地授权控制</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<h2>Ops-Agent 端侧临时授权</h2>
<p>仅限本机 127.0.0.1 访问，默认单次授权 15 分钟，随时可一键紧急中止。</p>
<div>
  <button id="btn-grant" class="grant">开启 15 分钟运维授权</button>
  <button id="btn-revoke" class="revoke">紧急中止授权</button>
  <button id="btn-ocr">确认单次窗口截屏 OCR</button>
</div>
<pre id="out">加载中...</pre>
<script src="/app.js"></script>
</body></html>`
