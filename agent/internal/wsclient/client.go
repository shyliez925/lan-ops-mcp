package wsclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

const (
	defaultMaxConcurrentRPC   = 8
	defaultRPCTimeout         = 130 * time.Second
	defaultDiagRequestTimeout = 10 * time.Second
	minHealthyConnDuration    = 10 * time.Second
	initialReconnectBackoff   = 1 * time.Second
	maxReconnectBackoff       = 30 * time.Second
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

// DiagRequestMessage represents a client-initiated one-click AI diagnostic request sent to Ops-MCP Hub.
type DiagRequestMessage struct {
	Type     string `json:"type"`
	HostID   string `json:"host_id"`
	Symptom  string `json:"symptom"`
	Reporter string `json:"reporter"`
}

// DiagRequestAck represents the Hub acknowledgement for a client-initiated diag_request.
type DiagRequestAck struct {
	Type     string `json:"type"`
	OK       bool   `json:"ok"`
	TicketID string `json:"ticket_id,omitempty"`
	Status   string `json:"status,omitempty"`
	Error    string `json:"error,omitempty"`
}

// RPCRequest represents an inbound command from Ops-MCP Hub.
type RPCRequest struct {
	Type            string          `json:"type"`
	ReqID           string          `json:"req_id"`
	Method          string          `json:"method"`
	Params          json.RawMessage `json:"params"`
	SessionID       string          `json:"session_id,omitempty"`
	SessionToken    string          `json:"session_token,omitempty"` // backward compatibility
	CapabilityToken string          `json:"capability_token,omitempty"`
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
	verifier *auth.CapabilityVerifier
	verErr   error
	handler  RPCHandler
	logger   *log.Logger

	connMu     sync.RWMutex
	active     *wsConn
	activeDone chan struct{}
	updateCh   chan auth.UpdateEvent
	seq        uint64
	rpcSem     chan struct{}
	rpcTimeout time.Duration

	diagReqSem     chan struct{}
	diagAckMu      sync.Mutex
	diagAckCh      chan DiagRequestAck
	diagReqTimeout time.Duration
}

// NewClient constructs a Hub WebSocket client.
// When cfg.HubEd25519PublicKey is set, the client operates in managed-on-install mode
// using Ed25519 capability token verification without requiring local employee popup authorization.
func NewClient(cfg *config.Config, sessions *auth.SessionManager, handler RPCHandler, logger *log.Logger) *Client {
	if logger == nil {
		logger = log.New(os.Stdout, "[wsclient] ", log.LstdFlags)
	}
	c := &Client{
		cfg:            cfg,
		sessions:       sessions,
		handler:        handler,
		logger:         logger,
		updateCh:       make(chan auth.UpdateEvent, 16),
		rpcSem:         make(chan struct{}, defaultMaxConcurrentRPC),
		rpcTimeout:     defaultRPCTimeout,
		diagReqSem:     make(chan struct{}, 1),
		diagReqTimeout: defaultDiagRequestTimeout,
	}
	if cfg != nil && strings.TrimSpace(cfg.HubEd25519PublicKey) != "" {
		v, err := auth.NewCapabilityVerifier(cfg.HubEd25519PublicKey, cfg.HostID)
		if err != nil {
			c.verErr = err
		} else {
			c.verifier = v
		}
	}
	return c
}

// SetCapabilityVerifier injects a pre-constructed Ed25519 capability token verifier.
func (c *Client) SetCapabilityVerifier(v *auth.CapabilityVerifier) {
	c.verifier = v
	c.verErr = nil
}

// SetRPCTimeout overrides the per-RPC execution timeout (intended for unit tests).
func (c *Client) SetRPCTimeout(d time.Duration) {
	if d > 0 {
		c.rpcTimeout = d
	}
}

// SetDiagRequestTimeout overrides the diag_request_ack wait timeout (intended for unit tests).
func (c *Client) SetDiagRequestTimeout(d time.Duration) {
	if d > 0 {
		c.diagAckMu.Lock()
		c.diagReqTimeout = d
		c.diagAckMu.Unlock()
	}
}

func (c *Client) nextSeq() uint64 {
	return atomic.AddUint64(&c.seq, 1)
}

// SubmitDiagRequest sends a client-initiated diag_request over the active WebSocket connection
// and waits up to 10 seconds for the Hub's diag_request_ack response.
func (c *Client) SubmitDiagRequest(ctx context.Context, symptom, reporter string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	symptom = strings.TrimSpace(symptom)
	if symptom == "" {
		return "", errors.New("symptom is required")
	}
	reporter = strings.TrimSpace(reporter)
	if reporter == "" {
		reporter = "local-employee"
	}

	c.diagAckMu.Lock()
	timeout := c.diagReqTimeout
	c.diagAckMu.Unlock()
	if timeout <= 0 {
		timeout = defaultDiagRequestTimeout
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Serialize in-flight diag_request calls so each ack matches its sender safely.
	select {
	case c.diagReqSem <- struct{}{}:
		defer func() { <-c.diagReqSem }()
	case <-reqCtx.Done():
		return "", fmt.Errorf("diag_request canceled while waiting for active slot: %w", reqCtx.Err())
	}

	c.connMu.RLock()
	conn := c.active
	connDone := c.activeDone
	c.connMu.RUnlock()
	if conn == nil {
		return "", errors.New("hub websocket is not connected")
	}

	ackCh := make(chan DiagRequestAck, 1)
	c.diagAckMu.Lock()
	c.diagAckCh = ackCh
	c.diagAckMu.Unlock()
	defer func() {
		c.diagAckMu.Lock()
		if c.diagAckCh == ackCh {
			c.diagAckCh = nil
		}
		c.diagAckMu.Unlock()
	}()

	hostID := ""
	if c.cfg != nil {
		hostID = c.cfg.HostID
	}
	msg := DiagRequestMessage{
		Type:     "diag_request",
		HostID:   hostID,
		Symptom:  symptom,
		Reporter: reporter,
	}
	if err := c.sendJSON(conn, msg); err != nil {
		return "", fmt.Errorf("send diag_request: %w", err)
	}

	select {
	case ack := <-ackCh:
		if !ack.OK {
			errMsg := strings.TrimSpace(ack.Error)
			if errMsg == "" {
				errMsg = "hub rejected diag_request"
			}
			return "", errors.New(errMsg)
		}
		return ack.TicketID, nil
	case <-connDone:
		return "", errors.New("hub connection closed while awaiting diag_request_ack")
	case <-reqCtx.Done():
		return "", fmt.Errorf("await diag_request_ack: %w", reqCtx.Err())
	}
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
	if c.verErr != nil {
		return fmt.Errorf("invalid hub_ed25519_public_key: %w", c.verErr)
	}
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
	connDone := make(chan struct{})
	c.connMu.Lock()
	c.active = conn
	c.activeDone = connDone
	c.connMu.Unlock()
	defer func() {
		c.connMu.Lock()
		if c.active == conn {
			c.active = nil
			c.activeDone = nil
		}
		c.connMu.Unlock()
		close(connDone)
		_ = conn.Close()
	}()

	// 1. Send register message immediately on connect (managed-on-install: ready for Hub-signed RPCs immediately)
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

	// In legacy session mode (no Ed25519 Hub public key configured), send initial session_update sync.
	if c.verifier == nil && c.sessions != nil {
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
	}

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 2. Heartbeat & (optional legacy) session_update pump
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
				authorized := c.verifier != nil
				if !authorized && c.sessions != nil {
					authorized = c.sessions.Status().Authorized
				}
				hb := HeartbeatMessage{
					Type:       "heartbeat",
					HostID:     c.cfg.HostID,
					Authorized: authorized,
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
				if c.verifier != nil {
					continue
				}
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

	// 3. Inbound read loop for rpc_request and diag_request_ack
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
		switch envelope.Type {
		case "rpc_request":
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
		case "diag_request_ack":
			var ack DiagRequestAck
			if err := json.Unmarshal(raw, &ack); err != nil {
				continue
			}
			c.diagAckMu.Lock()
			if c.diagAckCh != nil {
				select {
				case c.diagAckCh <- ack:
				default:
				}
				c.diagAckCh = nil
			}
			c.diagAckMu.Unlock()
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

	// Authorization check:
	// 1) When HubEd25519PublicKey is configured, enforce Ed25519 capability token verification (managed-on-install).
	// 2) Otherwise fall back to legacy local session_id / session_token validation for compatibility tests.
	if c.verifier != nil {
		if _, err := c.verifier.Verify(req.CapabilityToken, req.Method, req.Params); err != nil {
			_ = c.sendJSON(conn, RPCResponse{
				Type:  "rpc_response",
				ReqID: req.ReqID,
				OK:    false,
				Error: err.Error(),
			})
			return
		}
	} else {
		sessionID := req.SessionID
		if sessionID == "" {
			sessionID = req.SessionToken
		}
		if c.sessions == nil || !c.sessions.Validate(sessionID) {
			_ = c.sendJSON(conn, RPCResponse{
				Type:  "rpc_response",
				ReqID: req.ReqID,
				OK:    false,
				Error: "session_not_authorized",
			})
			return
		}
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
