package wsclient

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	closeNormalClosure = 1000
	closeProtocolError = 1002

	maxMessageBytes    = 8 * 1024 * 1024 // 8MB aggregate message limit
	defaultReadTimeout = 90 * time.Second
)

// wsConn is a minimal, spec-compliant RFC6455 WebSocket client connection using only Go stdlib.
type wsConn struct {
	conn        net.Conn
	br          *bufio.Reader
	writeMu     sync.Mutex
	readTimeout time.Duration
}

// SetReadTimeout overrides the idle read deadline applied per frame read.
func (c *wsConn) SetReadTimeout(d time.Duration) {
	c.readTimeout = d
}

// dialRFC6455 performs an HTTP/1.1 WebSocket Upgrade handshake over TCP or TLS (mTLS),
// mandatorily sending X-Host-Id and X-Agent-Token headers.
func dialRFC6455(ctx context.Context, rawURL string, tlsCfg *tls.Config, headers http.Header) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse hub url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("unsupported websocket scheme %q", u.Scheme)
	}

	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if scheme == "wss" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("dial tcp %s: %w", host, err)
	}

	var conn net.Conn = rawConn
	if scheme == "wss" {
		cfg := tlsCfg
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			cfg = cfg.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		tconn := tls.Client(rawConn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		conn = tconn
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	var hb strings.Builder
	fmt.Fprintf(&hb, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&hb, "Host: %s\r\n", sanitizeHeaderValue(u.Host))
	hb.WriteString("Upgrade: websocket\r\n")
	hb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&hb, "Sec-WebSocket-Key: %s\r\n", secKey)
	hb.WriteString("Sec-WebSocket-Version: 13\r\n")

	hostIDVal := ""
	agentTokenVal := ""
	if headers != nil {
		hostIDVal = headers.Get("X-Host-Id")
		agentTokenVal = headers.Get("X-Agent-Token")
	}
	fmt.Fprintf(&hb, "X-Host-Id: %s\r\n", sanitizeHeaderValue(hostIDVal))
	fmt.Fprintf(&hb, "X-Agent-Token: %s\r\n", sanitizeHeaderValue(agentTokenVal))

	if headers != nil {
		for k, vals := range headers {
			if strings.EqualFold(k, "X-Host-Id") || strings.EqualFold(k, "X-Agent-Token") {
				continue
			}
			for _, v := range vals {
				fmt.Fprintf(&hb, "%s: %s\r\n", sanitizeHeaderValue(k), sanitizeHeaderValue(v))
			}
		}
	}
	hb.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(hb.String())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read upgrade response: %w", err)
	}
	_ = resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket upgrade rejected: status %d", resp.StatusCode)
	}
	expectedAccept := computeAcceptKey(secKey)
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		_ = conn.Close()
		return nil, errors.New("websocket upgrade failed: invalid Sec-WebSocket-Accept")
	}

	return &wsConn{
		conn:        conn,
		br:          br,
		readTimeout: defaultReadTimeout,
	}, nil
}

func sanitizeHeaderValue(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return v
}

func computeAcceptKey(secKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(secKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// WriteText sends a masked RFC6455 text frame (client-to-server frames MUST be masked).
func (c *wsConn) WriteText(payload []byte) error {
	return c.writeFrame(opText, payload)
}

// WritePing sends a masked RFC6455 ping control frame.
func (c *wsConn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrame(opPing, payload)
}

func (c *wsConn) writeClose(code uint16, reason string) error {
	reasonBytes := []byte(reason)
	if len(reasonBytes) > 123 {
		reasonBytes = reasonBytes[:123]
	}
	payload := make([]byte, 2+len(reasonBytes))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reasonBytes)
	return c.writeFrame(opClose, payload)
}

func (c *wsConn) failProtocol(reason string) error {
	_ = c.writeClose(closeProtocolError, reason)
	_ = c.conn.Close()
	return fmt.Errorf("websocket protocol error: %s", reason)
}

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode) // FIN=1

	plen := len(payload)
	switch {
	case plen <= 125:
		header = append(header, 0x80|byte(plen))
	case plen <= 65535:
		header = append(header, 0x80|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(plen))
		header = append(header, ext[:]...)
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		header = append(header, ext[:]...)
	}
	header = append(header, maskKey[:]...)

	masked := make([]byte, plen)
	for i := 0; i < plen; i++ {
		masked[i] = payload[i] ^ maskKey[i%4]
	}

	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write(header); err != nil {
		return err
	}
	if plen > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

// ReadMessage reads a complete text/binary message, enforcing RFC6455 framing rules,
// an 8MB aggregate message limit, and idle read timeout refreshed on frames/Pong.
func (c *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	inFragment := false

	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case opPing:
			_ = c.writeFrame(opPong, payload)
			continue
		case opPong:
			// Pong refreshes the read deadline on the next readFrame iteration.
			continue
		case opClose:
			_ = c.writeClose(closeNormalClosure, "normal closure")
			return nil, io.EOF
		case opText, opBinary:
			if inFragment {
				return nil, c.failProtocol("unexpected data frame during fragmented message")
			}
			if len(payload) > maxMessageBytes {
				return nil, c.failProtocol("message exceeds 8MB limit")
			}
			msg = append(msg[:0], payload...)
			if fin {
				return msg, nil
			}
			inFragment = true
		case opContinuation:
			if !inFragment {
				return nil, c.failProtocol("unexpected continuation frame")
			}
			if len(msg)+len(payload) > maxMessageBytes {
				return nil, c.failProtocol("fragmented message exceeds 8MB limit")
			}
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, c.failProtocol(fmt.Sprintf("reserved opcode 0x%x", opcode))
		}
	}
}

func isValidOpcode(opcode byte) bool {
	switch opcode {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
		return true
	default:
		return false
	}
}

func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	if c.readTimeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.readTimeout))
	}

	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	if (hdr[0] & 0x70) != 0 {
		return false, 0, nil, c.failProtocol("non-zero RSV bits")
	}

	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	if !isValidOpcode(opcode) {
		return false, 0, nil, c.failProtocol(fmt.Sprintf("reserved opcode 0x%x", opcode))
	}

	masked := (hdr[1] & 0x80) != 0
	if masked {
		// RFC6455 Section 5.1: server-to-client frames MUST NOT be masked.
		return false, 0, nil, c.failProtocol("server-to-client frame must not be masked")
	}

	plen := uint64(hdr[1] & 0x7F)
	isControl := opcode >= 0x8
	if isControl {
		if !fin {
			return false, 0, nil, c.failProtocol("fragmented control frame")
		}
		if plen > 125 {
			return false, 0, nil, c.failProtocol("control frame payload exceeds 125 bytes")
		}
	}

	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}

	if plen > maxMessageBytes {
		return false, 0, nil, c.failProtocol("frame exceeds 8MB limit")
	}

	payload = make([]byte, plen)
	if plen > 0 {
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
	}
	return fin, opcode, payload, nil
}

func (c *wsConn) Close() error {
	_ = c.writeClose(closeNormalClosure, "normal closure")
	return c.conn.Close()
}
