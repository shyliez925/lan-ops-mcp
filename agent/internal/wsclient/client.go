package wsclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

const (
	defaultMaxConcurrentRPC = 8
	defaultRPCTimeout       = 30 * time.Second
	minHealthyConnDuration  = 10 * time.Second
	initialReconnectBackoff = 1 * time.Second
	maxReconnectBackoff     = 30 * time.Second
)

// RPCHandler dispatches validated RPC requests to diag or runbook implementations.
type RPCHandler func(method string, params json.RawMessage) (interface{}, error)

// RegisterMessage matches the Hub registration protocol.
type RegisterMessage struct {
	Type         string `json:"type"`
	HostID       string `json:"host_id"`
	Hostname     string `json:"hostname"`
	Dept         string `json:"dept"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

// HeartbeatMessage matches the Hub heartbeat protocol (scrubbed of session credentials).
type HeartbeatMessage struct {
	Type       string `json:"type"`
	HostID     string `json:"host_id"`
	Authorized bool   `json:"authorized"`
	Seq        uint64 `json:"seq"`
}

// SessionUpdateMessage matches the Hub session grant/revoke notification protocol.
type SessionUpdateMessage struct {
	Type      string `json:"type"`
	HostID    string `json:"host_id"`
	Action    string `json:"action"` // "grant" | "revoke"
	SessionID string `json:"session_id"`
	ExpiresAt string `json:"expires_at"`
	User      string `json:"user"`
	Seq       uint64 `json:"seq"`
}

// RPCRequest represents an inbound command from Ops-MCP Hub.
type RPCRequest struct {
	Type         string          `json:"type"`
	ReqID        string          `json:"req_id"`
	Method       string          `json:"method"`
	Params       json.RawMessage `json:"params"`
	SessionID    string          `json:"session_id"`
	SessionToken string          `json:"session_token,omitempty"` // backward compatibility
}

// RPCResponse represents the outbound execution result returned to Ops-MCP Hub.
type RPCResponse struct {
	Type  string      `json:"type"`
	ReqID string      `json:"req_id"`
	OK    bool        `json:"ok"`
	Data  interface{} `json:"data,omitempty"`
	Error string      `json:"error,omitempty"`
}

// Client manages the persistent reverse WebSocket connection to Ops-MCP Hub.
type Client struct {
	cfg      *config.Config
	sessions *auth.SessionManager
	handler  RPCHandler
	logger   *log.Logger

	connMu     sync.RWMutex
	active     *wsConn
	updateCh   chan auth.UpdateEvent
	seq        uint64
	rpcSem     chan struct{}
	rpcTimeout time.Duration
}

// NewClient constructs a Hub WebSocket client.
func NewClient(cfg *config.Config, sessions *auth.SessionManager, handler RPCHandler, logger *log.Logger) *Client {
	if logger == nil {
		logger = log.New(os.Stdout, "[wsclient] ", log.LstdFlags)
	}
	c := &Client{
		cfg:        cfg,
		sessions:   sessions,
		handler:    handler,
		logger:     logger,
		updateCh:   make(chan auth.UpdateEvent, 16),
		rpcSem:     make(chan struct{}, defaultMaxConcurrentRPC),
		rpcTimeout: defaultRPCTimeout,
	}
	return c
}

// SetRPCTimeout overrides the per-RPC execution timeout (intended for unit tests).
func (c *Client) SetRPCTimeout(d time.Duration) {
	if d > 0 {
		c.rpcTimeout = d
	}
}

func (c *Client) nextSeq() uint64 {
	return atomic.AddUint64(&c.seq, 1)
}

// NotifySessionUpdate queues a local employee grant/revoke event to send to Hub.
func (c *Client) NotifySessionUpdate(ev auth.UpdateEvent) {
	select {
	case c.updateCh <- ev:
	default:
		// Drop oldest if channel is full
		select {
		case <-c.updateCh:
		default:
		}
		select {
		case c.updateCh <- ev:
		default:
		}
	}
}

// BuildTLSConfig loads CA and optional mTLS client certificates from config.
func BuildTLSConfig(tlsCfg config.TLSConfig) (*tls.Config, error) {
	out := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: tlsCfg.InsecureSkipVerify,
	}
	if tlsCfg.CACert != "" {
		pemBytes, err := os.ReadFile(tlsCfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert %q: %w", tlsCfg.CACert, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse ca_cert %q: no valid PEM certificates", tlsCfg.CACert)
		}
		out.RootCAs = pool
	}
	if tlsCfg.ClientCert != "" && tlsCfg.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(tlsCfg.ClientCert, tlsCfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}
	return out, nil
}

// sanitizeURLForLog strips userinfo (credentials) from a URL before logging.
func sanitizeURLForLog(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	return u.String()
}

// jitteredBackoff adds cryptographically random jitter (±25%) to base backoff duration.
func jitteredBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return initialReconnectBackoff
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// Map random uint64 into [0.75, 1.25] multiplier.
	r := float64(binary.BigEndian.Uint64(b[:])%10000) / 10000.0
	factor := 0.75 + 0.50*r
	out := time.Duration(float64(base) * factor)
	if out <= 0 {
		return base
	}
	return out
}

// Run maintains the reverse connection with jittered exponential backoff until ctx is canceled.
// Backoff is only reset after a connection survives longer than 10 seconds.
func (c *Client) Run(ctx context.Context) error {
	tlsCfg, err := BuildTLSConfig(c.cfg.TLS)
	if err != nil {
		return err
	}

	backoff := initialReconnectBackoff
	safeURL := sanitizeURLForLog(c.cfg.HubURL)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		headers := http.Header{}
		headers.Set("X-Host-Id", c.cfg.HostID)
		headers.Set("X-Agent-Token", c.cfg.AgentToken)

		c.logger.Printf("connecting to hub %s ...", safeURL)
		conn, err := dialRFC6455(ctx, c.cfg.HubURL, tlsCfg, headers)
		if err != nil {
			wait := jitteredBackoff(backoff)
			c.logger.Printf("hub connect failed: %v (retrying in %s)", err, wait)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			backoff *= 2
			if backoff > maxReconnectBackoff {
				backoff = maxReconnectBackoff
			}
			continue
		}

		connStart := time.Now()
		c.logger.Printf("connected to hub %s", safeURL)
		if err := c.serveConnection(ctx, conn); err != nil && ctx.Err() == nil {
			c.logger.Printf("hub connection closed: %v", err)
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if time.Since(connStart) >= minHealthyConnDuration {
			backoff = initialReconnectBackoff
		} else {
			wait := jitteredBackoff(backoff)
			c.logger.Printf("hub connection short-lived (%s < %s), backing off %s", time.Since(connStart).Round(time.Millisecond), minHealthyConnDuration, wait)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			backoff *= 2
			if backoff > maxReconnectBackoff {
				backoff = maxReconnectBackoff
			}
		}
	}
}

func (c *Client) serveConnection(ctx context.Context, conn *wsConn) error {
	c.connMu.Lock()
	c.active = conn
	c.connMu.Unlock()
	defer func() {
		c.connMu.Lock()
		if c.active == conn {
			c.active = nil
		}
		c.connMu.Unlock()
		_ = conn.Close()
	}()

	// 1. Send register message immediately on connect
	hostname, _ := os.Hostname()
	reg := RegisterMessage{
		Type:         "register",
		HostID:       c.cfg.HostID,
		Hostname:     hostname,
		Dept:         c.cfg.Dept,
		OS:           runtime.GOOS,
		AgentVersion: config.AgentVersion,
	}
	if err := c.sendJSON(conn, reg); err != nil {
		return fmt.Errorf("send register: %w", err)
	}

	// Drain stale pre-reconnect update events before sending authoritative full-state sync.
	for {
		select {
		case <-c.updateCh:
		default:
			goto drained
		}
	}
drained:

	// Full-state session sync on every connect/reconnect to prevent missed grant/revoke events.
	snap := c.sessions.Status()
	syncMsg := SessionUpdateMessage{
		Type:      "session_update",
		HostID:    c.cfg.HostID,
		Action:    "revoke",
		SessionID: "",
		ExpiresAt: "",
		User:      snap.User,
		Seq:       c.nextSeq(),
	}
	if snap.Authorized {
		syncMsg.Action = "grant"
		syncMsg.SessionID = snap.SessionToken
		syncMsg.ExpiresAt = snap.ExpiresAtRFC3339()
	}
	if err := c.sendJSON(conn, syncMsg); err != nil {
		return fmt.Errorf("send initial session_update: %w", err)
	}

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 2. Heartbeat & session_update pump
	hbSec := c.cfg.HeartbeatIntervalSec
	if hbSec <= 0 {
		hbSec = config.DefaultHeartbeatIntervalSec
	}
	errCh := make(chan error, 1)

	go func() {
		ticker := time.NewTicker(time.Duration(hbSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				snap := c.sessions.Status()
				hb := HeartbeatMessage{
					Type:       "heartbeat",
					HostID:     c.cfg.HostID,
					Authorized: snap.Authorized,
					Seq:        c.nextSeq(),
				}
				if err := c.sendJSON(conn, hb); err != nil {
					select {
					case errCh <- err:
					default:
					}
					cancel()
					return
				}
			case ev := <-c.updateCh:
				expires := ""
				if !ev.ExpiresAt.IsZero() {
					expires = ev.ExpiresAt.UTC().Format(time.RFC3339)
				}
				msg := SessionUpdateMessage{
					Type:      "session_update",
					HostID:    c.cfg.HostID,
					Action:    ev.Action,
					SessionID: ev.SessionToken,
					ExpiresAt: expires,
					User:      ev.User,
					Seq:       c.nextSeq(),
				}
				if err := c.sendJSON(conn, msg); err != nil {
					select {
					case errCh <- err:
					default:
					}
					cancel()
					return
				}
			}
		}
	}()

	// Close connection if context is canceled
	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	// 3. Inbound read loop for rpc_request
	for {
		raw, err := conn.ReadMessage()
		if err != nil {
			select {
			case sendErr := <-errCh:
				return sendErr
			default:
				return err
			}
		}

		var envelope struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			continue
		}
		if envelope.Type == "rpc_request" {
			var req RPCRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				continue
			}
			select {
			case c.rpcSem <- struct{}{}:
				go c.handleRPC(connCtx, conn, req)
			default:
				_ = c.sendJSON(conn, RPCResponse{
					Type:  "rpc_response",
					ReqID: req.ReqID,
					OK:    false,
					Error: "rpc_concurrency_limit_exceeded",
				})
			}
		}
	}
}

func (c *Client) handleRPC(connCtx context.Context, conn *wsConn, req RPCRequest) {
	defer func() {
		<-c.rpcSem
	}()
	defer func() {
		if r := recover(); r != nil {
			c.logger.Printf("panic recovered in handleRPC (req_id=%s method=%s): %v", req.ReqID, req.Method, r)
			_ = c.sendJSON(conn, RPCResponse{
				Type:  "rpc_response",
				ReqID: req.ReqID,
				OK:    false,
				Error: fmt.Sprintf("internal_panic: %v", r),
			})
		}
	}()

	// Strict local session_id check (backward-compatible with session_token) via constant-time compare
	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = req.SessionToken
	}
	if !c.sessions.Validate(sessionID) {
		_ = c.sendJSON(conn, RPCResponse{
			Type:  "rpc_response",
			ReqID: req.ReqID,
			OK:    false,
			Error: "session_not_authorized",
		})
		return
	}

	if c.handler == nil {
		_ = c.sendJSON(conn, RPCResponse{
			Type:  "rpc_response",
			ReqID: req.ReqID,
			OK:    false,
			Error: "rpc_handler_not_configured",
		})
		return
	}

	rpcCtx, cancel := context.WithTimeout(connCtx, c.rpcTimeout)
	defer cancel()

	type rpcResult struct {
		data     interface{}
		err      error
		panicked interface{}
	}
	resCh := make(chan rpcResult, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				resCh <- rpcResult{panicked: r}
			}
		}()
		data, err := c.handler(req.Method, req.Params)
		resCh <- rpcResult{data: data, err: err}
	}()

	select {
	case <-rpcCtx.Done():
		errMsg := "rpc_timeout"
		if connCtx.Err() != nil {
			errMsg = "rpc_canceled"
		}
		_ = c.sendJSON(conn, RPCResponse{
			Type:  "rpc_response",
			ReqID: req.ReqID,
			OK:    false,
			Error: errMsg,
		})
		return
	case res := <-resCh:
		if res.panicked != nil {
			c.logger.Printf("panic recovered in rpc handler (req_id=%s method=%s): %v", req.ReqID, req.Method, res.panicked)
			_ = c.sendJSON(conn, RPCResponse{
				Type:  "rpc_response",
				ReqID: req.ReqID,
				OK:    false,
				Error: fmt.Sprintf("internal_panic: %v", res.panicked),
			})
			return
		}
		if res.err != nil {
			_ = c.sendJSON(conn, RPCResponse{
				Type:  "rpc_response",
				ReqID: req.ReqID,
				OK:    false,
				Error: res.err.Error(),
			})
			return
		}
		_ = c.sendJSON(conn, RPCResponse{
			Type:  "rpc_response",
			ReqID: req.ReqID,
			OK:    true,
			Data:  res.data,
		})
	}
}

func (c *Client) sendJSON(conn *wsConn, v interface{}) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return conn.WriteText(payload)
}
