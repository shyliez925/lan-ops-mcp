package wsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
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

// HeartbeatMessage matches the Hub 30s heartbeat protocol.
type HeartbeatMessage struct {
	Type         string `json:"type"`
	HostID       string `json:"host_id"`
	Authorized   bool   `json:"authorized"`
	SessionToken string `json:"session_token"`
	ExpiresAt    string `json:"expires_at"`
}

// SessionUpdateMessage matches the Hub session grant/revoke notification protocol.
type SessionUpdateMessage struct {
	Type         string `json:"type"`
	HostID       string `json:"host_id"`
	Action       string `json:"action"` // "grant" | "revoke"
	SessionToken string `json:"session_token"`
	ExpiresAt    string `json:"expires_at"`
	User         string `json:"user"`
}

// RPCRequest represents an inbound command from Ops-MCP Hub.
type RPCRequest struct {
	Type         string          `json:"type"`
	ReqID        string          `json:"req_id"`
	Method       string          `json:"method"`
	Params       json.RawMessage `json:"params"`
	SessionToken string          `json:"session_token"`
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

	connMu   sync.RWMutex
	active   *wsConn
	updateCh chan auth.UpdateEvent
}

// NewClient constructs a Hub WebSocket client.
func NewClient(cfg *config.Config, sessions *auth.SessionManager, handler RPCHandler, logger *log.Logger) *Client {
	if logger == nil {
		logger = log.New(os.Stdout, "[wsclient] ", log.LstdFlags)
	}
	c := &Client{
		cfg:      cfg,
		sessions: sessions,
		handler:  handler,
		logger:   logger,
		updateCh: make(chan auth.UpdateEvent, 16),
	}
	return c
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
		c.updateCh <- ev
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

// Run maintains the reverse connection with exponential backoff until ctx is canceled.
func (c *Client) Run(ctx context.Context) error {
	tlsCfg, err := BuildTLSConfig(c.cfg.TLS)
	if err != nil {
		return err
	}

	backoff := 1 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		c.logger.Printf("connecting to hub %s ...", c.cfg.HubURL)
		conn, err := dialRFC6455(ctx, c.cfg.HubURL, tlsCfg)
		if err != nil {
			c.logger.Printf("hub connect failed: %v (retrying in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = 1 * time.Second
		c.logger.Printf("connected to hub %s", c.cfg.HubURL)
		if err := c.serveConnection(ctx, conn); err != nil && ctx.Err() == nil {
			c.logger.Printf("hub connection closed: %v", err)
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

	// If already authorized (e.g. --auto-authorize), immediately sync current session
	if snap := c.sessions.Status(); snap.Authorized {
		_ = c.sendJSON(conn, SessionUpdateMessage{
			Type:         "session_update",
			HostID:       c.cfg.HostID,
			Action:       "grant",
			SessionToken: snap.SessionToken,
			ExpiresAt:    snap.ExpiresAtRFC3339(),
			User:         snap.User,
		})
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
					Type:         "heartbeat",
					HostID:       c.cfg.HostID,
					Authorized:   snap.Authorized,
					SessionToken: snap.SessionToken,
					ExpiresAt:    snap.ExpiresAtRFC3339(),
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
					Type:         "session_update",
					HostID:       c.cfg.HostID,
					Action:       ev.Action,
					SessionToken: ev.SessionToken,
					ExpiresAt:    expires,
					User:         ev.User,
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
			go c.handleRPC(conn, req)
		}
	}
}

func (c *Client) handleRPC(conn *wsConn, req RPCRequest) {
	// Strict local session_token check before dispatching any diagnostic or remediation action
	if !c.sessions.Validate(req.SessionToken) {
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

	data, err := c.handler(req.Method, req.Params)
	if err != nil {
		_ = c.sendJSON(conn, RPCResponse{
			Type:  "rpc_response",
			ReqID: req.ReqID,
			OK:    false,
			Error: err.Error(),
		})
		return
	}

	_ = c.sendJSON(conn, RPCResponse{
		Type:  "rpc_response",
		ReqID: req.ReqID,
		OK:    true,
		Data:  data,
	})
}

func (c *Client) sendJSON(conn *wsConn, v interface{}) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return conn.WriteText(payload)
}
