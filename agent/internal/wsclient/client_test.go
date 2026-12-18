package wsclient

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

// minimalTestWSServer accepts one RFC6455 client connection for end-to-end protocol verification.
func startMockHub(t *testing.T, handler func(conn net.Conn, br *bufio.Reader)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock hub: %v", err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		accept := computeAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
		handler(conn, br)
	}()
	return "ws://" + ln.Addr().String() + "/ws/agent", func() { _ = ln.Close() }
}

func serverWriteText(conn net.Conn, payload []byte) error {
	hdr := []byte{0x81}
	plen := len(payload)
	if plen <= 125 {
		hdr = append(hdr, byte(plen))
	} else {
		hdr = append(hdr, 126, byte(plen>>8), byte(plen))
	}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}

func serverReadText(br *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	masked := (hdr[1] & 0x80) != 0
	plen := uint64(hdr[1] & 0x7F)
	if plen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, plen)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= maskKey[i%4]
		}
	}
	return buf, nil
}

func TestWSClientProtocolAndUnauthorizedRejection(t *testing.T) {
	done := make(chan error, 1)

	var validToken string
	sessions := auth.NewSessionManager(15*time.Minute, nil)
	snap, err := sessions.Grant("tester", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	validToken = snap.SessionToken

	wsURL, closeHub := startMockHub(t, func(conn net.Conn, br *bufio.Reader) {
		// 1. Expect register
		raw1, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var reg RegisterMessage
		if err := json.Unmarshal(raw1, &reg); err != nil || reg.Type != "register" || reg.HostID != "node-test" {
			done <- io.ErrUnexpectedEOF
			return
		}

		// 2. Expect initial session_update (because session was already granted)
		raw2, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var su SessionUpdateMessage
		if err := json.Unmarshal(raw2, &su); err != nil || su.Type != "session_update" || su.Action != "grant" {
			done <- io.ErrUnexpectedEOF
			return
		}

		// 3. Send unauthorized rpc_request -> expect session_not_authorized
		unauthReq, _ := json.Marshal(RPCRequest{
			Type:         "rpc_request",
			ReqID:        "req-unauth",
			Method:       "get_host_health",
			SessionToken: "invalid-token",
		})
		_ = serverWriteText(conn, unauthReq)

		raw3, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp1 RPCResponse
		if err := json.Unmarshal(raw3, &resp1); err != nil || resp1.OK || resp1.Error != "session_not_authorized" || resp1.ReqID != "req-unauth" {
			done <- io.ErrUnexpectedEOF
			return
		}

		// 4. Send authorized rpc_request -> expect ok=true
		authReq, _ := json.Marshal(RPCRequest{
			Type:         "rpc_request",
			ReqID:        "req-ok",
			Method:       "ping_test",
			SessionToken: validToken,
		})
		_ = serverWriteText(conn, authReq)

		raw4, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp2 RPCResponse
		if err := json.Unmarshal(raw4, &resp2); err != nil || !resp2.OK || resp2.ReqID != "req-ok" {
			done <- io.ErrUnexpectedEOF
			return
		}

		done <- nil
	})
	defer closeHub()

	cfg := config.Default()
	cfg.HubURL = wsURL
	cfg.HostID = "node-test"
	cfg.Dept = "ops"
	cfg.HeartbeatIntervalSec = 30

	client := NewClient(cfg, sessions, func(method string, params json.RawMessage) (interface{}, error) {
		return map[string]string{"method": method, "status": "ok"}, nil
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_ = client.Run(ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("mock hub protocol verification failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for WS protocol test")
	}
}
