package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	DefaultSessionTTL = 15 * time.Minute
	MaxSessionTTL     = 60 * time.Minute
)

// SessionSnapshot represents an immutable view of the current authorization state.
type SessionSnapshot struct {
	Authorized   bool      `json:"authorized"`
	SessionToken string    `json:"session_token"`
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
	onChange     func(UpdateEvent)
}

// NewSessionManager creates a new SessionManager with the given default TTL.
func NewSessionManager(defaultTTL time.Duration, onChange func(UpdateEvent)) *SessionManager {
	if defaultTTL <= 0 {
		defaultTTL = DefaultSessionTTL
	}
	return &SessionManager{
		defaultTTL: defaultTTL,
		nowFunc:    time.Now,
		onChange:   onChange,
	}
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

// Validate checks whether the provided token matches the active, unexpired session token.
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

// LocalControlHandler returns an http.Handler for the local tray/employee control UI and API.
func (m *SessionManager) LocalControlHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(localControlHTML))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		snap := m.Status()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"authorized":    snap.Authorized,
			"session_token": snap.SessionToken,
			"expires_at":    snap.ExpiresAtRFC3339(),
			"user":          snap.User,
		})
	})

	mux.HandleFunc("/api/grant", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			User            string `json:"user"`
			DurationMinutes int    `json:"duration_minutes"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		dur := time.Duration(req.DurationMinutes) * time.Minute
		snap, err := m.Grant(req.User, dur)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":            true,
			"authorized":    snap.Authorized,
			"session_token": snap.SessionToken,
			"expires_at":    snap.ExpiresAtRFC3339(),
			"user":          snap.User,
		})
	})

	mux.HandleFunc("/api/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		m.Revoke()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":         true,
			"authorized": false,
		})
	})

	mux.HandleFunc("/api/ocr/confirm", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		m.SetOCRConfirmed(true)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":            true,
			"ocr_confirmed": true,
		})
	})

	return mux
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

	srv := &http.Server{
		Handler:           m.LocalControlHandler(),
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

const localControlHTML = `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Ops-Agent 本地授权控制</title>
<style>body{font-family:sans-serif;max-width:460px;margin:40px auto;padding:16px}button{padding:10px 16px;margin:6px 4px;cursor:pointer}.grant{background:#16a34a;color:#fff;border:none}.revoke{background:#dc2626;color:#fff;border:none}pre{background:#f3f4f6;padding:12px;overflow:auto}</style>
</head>
<body>
<h2>Ops-Agent 端侧临时授权</h2>
<p>仅限本机 127.0.0.1 访问，默认单次授权 15 分钟，随时可一键紧急中止。</p>
<div>
  <button class="grant" onclick="act('/api/grant')">开启 15 分钟运维授权</button>
  <button class="revoke" onclick="act('/api/revoke')">紧急中止授权</button>
  <button onclick="act('/api/ocr/confirm')">确认单次窗口截屏 OCR</button>
</div>
<pre id="out">加载中...</pre>
<script>
async function refresh(){const r=await fetch('/api/status');document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2);}
async function act(p){await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});await refresh();}
refresh();
</script>
</body></html>`
