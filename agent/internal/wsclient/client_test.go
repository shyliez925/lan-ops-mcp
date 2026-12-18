package wsclient

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

// startMockHub accepts one RFC6455 client connection and passes the upgrade request to handler.
func startMockHub(t *testing.T, handler func(req *http.Request, conn net.Conn, br *bufio.Reader)) (string, func()) {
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
		handler(req, conn, br)
	}()
	return "ws://" + ln.Addr().String() + "/ws/agent", func() { _ = ln.Close() }
}

func serverWriteFrame(conn net.Conn, firstByte byte, masked bool, payload []byte) error {
	hdr := make([]byte, 0, 14+len(payload))
	hdr = append(hdr, firstByte)
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	plen := len(payload)
	switch {
	case plen <= 125:
		hdr = append(hdr, maskBit|byte(plen))
	case plen <= 65535:
		hdr = append(hdr, maskBit|126, byte(plen>>8), byte(plen))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		hdr = append(hdr, maskBit|127)
		hdr = append(hdr, ext[:]...)
	}
	if masked {
		maskKey := [4]byte{1, 2, 3, 4}
		hdr = append(hdr, maskKey[:]...)
		for i := range payload {
			hdr = append(hdr, payload[i]^maskKey[i%4])
		}
	} else {
		hdr = append(hdr, payload...)
	}
	_, err := conn.Write(hdr)
	return err
}

func serverWriteText(conn net.Conn, payload []byte) error {
	return serverWriteFrame(conn, 0x81, false, payload)
}

func serverReadFrame(br *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	plen := uint64(hdr[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	buf := make([]byte, plen)
	if _, err := io.ReadFull(br, buf); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= maskKey[i%4]
		}
	}
	return opcode, buf, nil
}

func serverReadText(br *bufio.Reader) ([]byte, error) {
	_, buf, err := serverReadFrame(br)
	return buf, err
}

func TestWSClientHandshakeHeadersProtocolAndScrubbedHeartbeat(t *testing.T) {
	done := make(chan error, 1)

	sessions := auth.NewSessionManager(15*time.Minute, nil)
	snap, err := sessions.Grant("tester", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	validSessionID := snap.SessionToken

	wsURL, closeHub := startMockHub(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		// Verify handshake headers (Issue #1)
		if req.Header.Get("X-Host-Id") != "node-test" {
			done <- fmt.Errorf("unexpected X-Host-Id: %q", req.Header.Get("X-Host-Id"))
			return
		}
		if req.Header.Get("X-Agent-Token") != "secret-agent-token-xyz" {
			done <- fmt.Errorf("unexpected X-Agent-Token: %q", req.Header.Get("X-Agent-Token"))
			return
		}

		// 1. Expect register
		raw1, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var reg RegisterMessage
		if err := json.Unmarshal(raw1, &reg); err != nil || reg.Type != "register" || reg.HostID != "node-test" {
			done <- fmt.Errorf("unexpected register: %s", string(raw1))
			return
		}

		// 2. Expect initial session_update with session_id + seq and NO session_token
		raw2, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		if strings.Contains(string(raw2), "session_token") {
			done <- fmt.Errorf("session_update must not contain session_token: %s", string(raw2))
			return
		}
		var su SessionUpdateMessage
		if err := json.Unmarshal(raw2, &su); err != nil || su.Type != "session_update" || su.Action != "grant" || su.SessionID != validSessionID || su.Seq == 0 {
			done <- fmt.Errorf("unexpected session_update: %s", string(raw2))
			return
		}

		// 3. Wait for heartbeat (1s interval) and verify NO session_token, ONLY type/host_id/authorized/seq
		rawHB, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var hbMap map[string]interface{}
		if err := json.Unmarshal(rawHB, &hbMap); err != nil {
			done <- err
			return
		}
		if hbMap["type"] != "heartbeat" {
			done <- fmt.Errorf("expected heartbeat, got: %s", string(rawHB))
			return
		}
		if _, leaked := hbMap["session_token"]; leaked {
			done <- fmt.Errorf("heartbeat leaked session_token: %s", string(rawHB))
			return
		}
		if len(hbMap) != 4 {
			done <- fmt.Errorf("expected exactly 4 fields in heartbeat (type, host_id, authorized, seq), got: %v", hbMap)
			return
		}

		// 4. Unauthorized rpc_request -> session_not_authorized
		unauthReq, _ := json.Marshal(RPCRequest{
			Type:      "rpc_request",
			ReqID:     "req-unauth",
			Method:    "get_host_health",
			SessionID: "invalid-session",
		})
		_ = serverWriteText(conn, unauthReq)
		raw3, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp1 RPCResponse
		if err := json.Unmarshal(raw3, &resp1); err != nil || resp1.OK || resp1.Error != "session_not_authorized" || resp1.ReqID != "req-unauth" {
			done <- fmt.Errorf("unexpected unauth resp: %s", string(raw3))
			return
		}

		// 5. Authorized rpc_request via session_id
		authReq, _ := json.Marshal(RPCRequest{
			Type:      "rpc_request",
			ReqID:     "req-ok-sid",
			Method:    "ping_test",
			SessionID: validSessionID,
		})
		_ = serverWriteText(conn, authReq)
		raw4, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp2 RPCResponse
		if err := json.Unmarshal(raw4, &resp2); err != nil || !resp2.OK || resp2.ReqID != "req-ok-sid" {
			done <- fmt.Errorf("unexpected ok resp (session_id): %s", string(raw4))
			return
		}

		// 6. Authorized rpc_request via backward-compatible session_token
		compatReq, _ := json.Marshal(RPCRequest{
			Type:         "rpc_request",
			ReqID:        "req-ok-compat",
			Method:       "ping_test",
			SessionToken: validSessionID,
		})
		_ = serverWriteText(conn, compatReq)
		raw5, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp3 RPCResponse
		if err := json.Unmarshal(raw5, &resp3); err != nil || !resp3.OK || resp3.ReqID != "req-ok-compat" {
			done <- fmt.Errorf("unexpected ok resp (compat): %s", string(raw5))
			return
		}

		done <- nil
	})
	defer closeHub()

	cfg := config.Default()
	cfg.HubURL = wsURL
	cfg.HostID = "node-test"
	cfg.AgentToken = "secret-agent-token-xyz"
	cfg.Dept = "ops"
	cfg.HeartbeatIntervalSec = 1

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

func TestWSClientPanicRecoveryTimeoutAndConcurrencyLimit(t *testing.T) {
	done := make(chan error, 1)
	sessions := auth.NewSessionManager(15*time.Minute, nil)
	snap, err := sessions.Grant("tester", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	sid := snap.SessionToken

	blockCh := make(chan struct{})
	defer close(blockCh)

	wsURL, closeHub := startMockHub(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		// Consume register + initial session_update
		if _, err := serverReadText(br); err != nil {
			done <- err
			return
		}
		if _, err := serverReadText(br); err != nil {
			done <- err
			return
		}

		// 1. Trigger panic in RPC handler -> expect recovered error response
		panicReq, _ := json.Marshal(RPCRequest{
			Type:      "rpc_request",
			ReqID:     "req-panic",
			Method:    "panic_method",
			SessionID: sid,
		})
		_ = serverWriteText(conn, panicReq)
		rawPanic, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var panicResp RPCResponse
		if err := json.Unmarshal(rawPanic, &panicResp); err != nil || panicResp.OK || !strings.Contains(panicResp.Error, "internal_panic") {
			done <- fmt.Errorf("expected internal_panic error, got: %s", string(rawPanic))
			return
		}

		// 2. Trigger RPC timeout
		slowReq, _ := json.Marshal(RPCRequest{
			Type:      "rpc_request",
			ReqID:     "req-slow",
			Method:    "slow_method",
			SessionID: sid,
		})
		_ = serverWriteText(conn, slowReq)
		rawSlow, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var slowResp RPCResponse
		if err := json.Unmarshal(rawSlow, &slowResp); err != nil || slowResp.OK || slowResp.Error != "rpc_timeout" {
			done <- fmt.Errorf("expected rpc_timeout, got: %s", string(rawSlow))
			return
		}

		// 3. Saturate concurrency limit (8 concurrent) and send 9th -> expect rpc_concurrency_limit_exceeded
		for i := 0; i < defaultMaxConcurrentRPC+1; i++ {
			r, _ := json.Marshal(RPCRequest{
				Type:      "rpc_request",
				ReqID:     fmt.Sprintf("req-conc-%d", i),
				Method:    "block_method",
				SessionID: sid,
			})
			_ = serverWriteText(conn, r)
		}
		sawLimit := false
		for i := 0; i < defaultMaxConcurrentRPC+1; i++ {
			raw, err := serverReadText(br)
			if err != nil {
				done <- err
				return
			}
			var resp RPCResponse
			if err := json.Unmarshal(raw, &resp); err == nil && resp.Error == "rpc_concurrency_limit_exceeded" {
				sawLimit = true
				break
			}
		}
		if !sawLimit {
			done <- fmt.Errorf("expected rpc_concurrency_limit_exceeded when sending %d concurrent RPCs", defaultMaxConcurrentRPC+1)
			return
		}

		done <- nil
	})
	defer closeHub()

	cfg := config.Default()
	cfg.HubURL = wsURL
	cfg.HostID = "node-robust"
	cfg.HeartbeatIntervalSec = 30

	client := NewClient(cfg, sessions, func(method string, params json.RawMessage) (interface{}, error) {
		switch method {
		case "panic_method":
			panic("boom-handler")
		case "slow_method":
			time.Sleep(400 * time.Millisecond)
			return "late", nil
		case "block_method":
			<-blockCh
			return "unblocked", nil
		default:
			return "ok", nil
		}
	}, nil)
	client.SetRPCTimeout(150 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_ = client.Run(ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("robustness test failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for robustness test")
	}
}

func TestRFC6455ProtocolValidationAndAggregateLimit(t *testing.T) {
	cases := []struct {
		name   string
		sender func(server net.Conn)
	}{
		{
			name: "non-zero RSV bits",
			sender: func(server net.Conn) {
				_ = serverWriteFrame(server, 0xC1, false, []byte("hi")) // FIN=1, RSV1=1, op=text
			},
		},
		{
			name: "reserved opcode",
			sender: func(server net.Conn) {
				_ = serverWriteFrame(server, 0x83, false, []byte("hi")) // op=0x3 reserved
			},
		},
		{
			name: "server masked frame rejected",
			sender: func(server net.Conn) {
				_ = serverWriteFrame(server, 0x81, true, []byte("hi"))
			},
		},
		{
			name: "unexpected continuation frame",
			sender: func(server net.Conn) {
				_ = serverWriteFrame(server, 0x80, false, []byte("orphan"))
			},
		},
		{
			name: "data frame during fragmentation",
			sender: func(server net.Conn) {
				_ = serverWriteFrame(server, 0x01, false, []byte("part1")) // FIN=0, op=text
				_ = serverWriteFrame(server, 0x81, false, []byte("bad"))   // FIN=1, op=text instead of continuation
			},
		},
		{
			name: "fragmented message exceeding 8MB",
			sender: func(server net.Conn) {
				chunk := make([]byte, 3*1024*1024)
				_ = serverWriteFrame(server, 0x01, false, chunk) // 3MB
				_ = serverWriteFrame(server, 0x00, false, chunk) // 6MB
				_ = serverWriteFrame(server, 0x80, false, chunk) // 9MB > 8MB
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSide, serverSide := net.Pipe()
			defer clientSide.Close()
			defer serverSide.Close()

			wc := &wsConn{
				conn:        clientSide,
				br:          bufio.NewReader(clientSide),
				readTimeout: 2 * time.Second,
			}

			var closeCode uint16
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				tc.sender(serverSide)
			}()
			go func() {
				defer wg.Done()
				br := bufio.NewReader(serverSide)
				op, payload, err := serverReadFrame(br)
				if err == nil && op == opClose && len(payload) >= 2 {
					closeCode = binary.BigEndian.Uint16(payload[:2])
				}
			}()

			if _, err := wc.ReadMessage(); err == nil {
				t.Fatalf("expected protocol error for case %q, got nil", tc.name)
			}
			wg.Wait()
			if closeCode != closeProtocolError {
				t.Fatalf("expected Close status 1002 for %q, got %d", tc.name, closeCode)
			}
		})
	}
}

func TestRFC6455ReadTimeoutAndNormalCloseCode(t *testing.T) {
	// 1. Read timeout triggers when server is silent
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	wc1 := &wsConn{conn: c1, br: bufio.NewReader(c1), readTimeout: 80 * time.Millisecond}
	if _, err := wc1.ReadMessage(); err == nil {
		t.Fatal("expected idle read timeout error")
	}

	// 2. Normal Close sends status code 1000
	c2, s2 := net.Pipe()
	defer s2.Close()
	wc2 := &wsConn{conn: c2, br: bufio.NewReader(c2), readTimeout: time.Second}
	codeCh := make(chan uint16, 1)
	go func() {
		op, payload, err := serverReadFrame(bufio.NewReader(s2))
		if err == nil && op == opClose && len(payload) >= 2 {
			codeCh <- binary.BigEndian.Uint16(payload[:2])
			return
		}
		codeCh <- 0
	}()
	_ = wc2.Close()
	if got := <-codeCh; got != closeNormalClosure {
		t.Fatalf("expected Close status 1000, got %d", got)
	}
}

func TestReconnectFullStateSyncAndMonotonicSeq(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sessions := auth.NewSessionManager(15*time.Minute, nil)
	if _, err := sessions.Grant("alice", 15*time.Minute); err != nil {
		t.Fatal(err)
	}

	var seqs []uint64
	var actions []string
	done := make(chan error, 1)

	go func() {
		for connIdx := 0; connIdx < 2; connIdx++ {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			accept := computeAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
			resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
			_, _ = conn.Write([]byte(resp))

			// Read register
			if _, err := serverReadText(br); err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			// Read full-state session_update
			rawSU, err := serverReadText(br)
			if err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			var su SessionUpdateMessage
			if err := json.Unmarshal(rawSU, &su); err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			seqs = append(seqs, su.Seq)
			actions = append(actions, su.Action)

			if connIdx == 0 {
				// Revoke while dropping connection to verify full-state sync on reconnect
				sessions.Revoke()
			}
			_ = conn.Close()
		}
		done <- nil
	}()

	cfg := config.Default()
	cfg.HubURL = "ws://" + ln.Addr().String() + "/ws/agent"
	cfg.HostID = "node-sync"
	cfg.HeartbeatIntervalSec = 30

	client := NewClient(cfg, sessions, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_ = client.Run(ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("reconnect sync test failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for reconnect sync test")
	}

	if len(actions) != 2 || actions[0] != "grant" || actions[1] != "revoke" {
		t.Fatalf("expected [grant, revoke] full-state sync across reconnect, got %v", actions)
	}
	if len(seqs) != 2 || !(seqs[1] > seqs[0]) {
		t.Fatalf("expected strictly monotonic seq across reconnect, got %v", seqs)
	}
}

func TestSanitizeURLForLogAndJitteredBackoff(t *testing.T) {
	got := sanitizeURLForLog("wss://admin:supersecret@hub.internal.lan:8443/ws/agent")
	if strings.Contains(got, "supersecret") || strings.Contains(got, "admin") {
		t.Fatalf("userinfo leaked in sanitized URL: %q", got)
	}
	if got != "wss://hub.internal.lan:8443/ws/agent" {
		t.Fatalf("unexpected sanitized URL: %q", got)
	}

	base := 4 * time.Second
	for i := 0; i < 20; i++ {
		d := jitteredBackoff(base)
		if d < 3*time.Second || d > 5*time.Second {
			t.Fatalf("jittered backoff %s out of expected [3s, 5s] range", d)
		}
	}
}

func TestWSClientSubmitDiagRequest(t *testing.T) {
	sessions := auth.NewSessionManager(15*time.Minute, nil)
	cfg := config.Default()
	cfg.HostID = "node-diag"
	cfg.HeartbeatIntervalSec = 30

	// 1. Not connected yet -> error
	unconnected := NewClient(cfg, sessions, nil, nil)
	if _, err := unconnected.SubmitDiagRequest(context.Background(), "ERP 无响应", "zhangsan"); err == nil {
		t.Fatal("expected error when calling SubmitDiagRequest while disconnected")
	}
	// Empty symptom -> error
	if _, err := unconnected.SubmitDiagRequest(context.Background(), "   ", "zhangsan"); err == nil {
		t.Fatal("expected error when symptom is empty")
	}

	readyCh := make(chan struct{})
	hubErrCh := make(chan error, 1)

	wsURL, closeHub := startMockHub(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		// Read initial register + session_update
		if _, err := serverReadText(br); err != nil {
			hubErrCh <- err
			return
		}
		if _, err := serverReadText(br); err != nil {
			hubErrCh <- err
			return
		}
		close(readyCh)

		// Request 1: expect valid diag_request -> reply ok=true with ticket_id
		raw1, err := serverReadText(br)
		if err != nil {
			hubErrCh <- err
			return
		}
		var dreq1 DiagRequestMessage
		if err := json.Unmarshal(raw1, &dreq1); err != nil {
			hubErrCh <- err
			return
		}
		if dreq1.Type != "diag_request" || dreq1.HostID != "node-diag" || dreq1.Symptom != "ERP 点击保存无响应" || dreq1.Reporter != "zhangsan" {
			hubErrCh <- fmt.Errorf("unexpected diag_request #1: %+v", dreq1)
			return
		}
		ack1, _ := json.Marshal(DiagRequestAck{
			Type:     "diag_request_ack",
			OK:       true,
			TicketID: "diag-20261218-001",
			Status:   "queued",
		})
		if err := serverWriteText(conn, ack1); err != nil {
			hubErrCh <- err
			return
		}

		// Request 2: concurrent callers (2 sequentialized requests)
		for i := 0; i < 2; i++ {
			raw, err := serverReadText(br)
			if err != nil {
				hubErrCh <- err
				return
			}
			var dreq DiagRequestMessage
			if err := json.Unmarshal(raw, &dreq); err != nil || dreq.Type != "diag_request" {
				hubErrCh <- fmt.Errorf("unexpected concurrent diag_request: %s", string(raw))
				return
			}
			ack, _ := json.Marshal(DiagRequestAck{
				Type:     "diag_request_ack",
				OK:       true,
				TicketID: fmt.Sprintf("diag-conc-%d", i+1),
				Status:   "queued",
			})
			if err := serverWriteText(conn, ack); err != nil {
				hubErrCh <- err
				return
			}
		}

		// Request 3: Hub rejects with ok=false
		if _, err := serverReadText(br); err != nil {
			hubErrCh <- err
			return
		}
		ackErr, _ := json.Marshal(DiagRequestAck{
			Type:  "diag_request_ack",
			OK:    false,
			Error: "rate_limited",
		})
		if err := serverWriteText(conn, ackErr); err != nil {
			hubErrCh <- err
			return
		}

		// Request 4: Hub does not reply -> client times out
		if _, err := serverReadText(br); err != nil {
			hubErrCh <- err
			return
		}
		time.Sleep(300 * time.Millisecond)
		hubErrCh <- nil
	})
	defer closeHub()

	cfg.HubURL = wsURL
	client := NewClient(cfg, sessions, nil, nil)
	client.SetDiagRequestTimeout(150 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_ = client.Run(ctx)
	}()

	select {
	case <-readyCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for mock hub connection")
	}

	// 2. Normal diag_request succeeds
	ticketID, err := client.SubmitDiagRequest(ctx, "ERP 点击保存无响应", "zhangsan")
	if err != nil {
		t.Fatalf("SubmitDiagRequest failed: %v", err)
	}
	if ticketID != "diag-20261218-001" {
		t.Fatalf("unexpected ticket_id: got %q, want %q", ticketID, "diag-20261218-001")
	}

	// 3. Concurrent thread-safe SubmitDiagRequest calls both succeed cleanly
	var wg sync.WaitGroup
	concErrs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tid, err := client.SubmitDiagRequest(ctx, fmt.Sprintf("并发故障 #%d", idx), "emp")
			if err != nil {
				concErrs <- err
				return
			}
			if !strings.HasPrefix(tid, "diag-conc-") {
				concErrs <- fmt.Errorf("unexpected concurrent ticket_id: %q", tid)
			}
		}(i)
	}
	wg.Wait()
	close(concErrs)
	for err := range concErrs {
		t.Fatalf("concurrent SubmitDiagRequest error: %v", err)
	}

	// 4. Hub rejection returns error
	if _, err := client.SubmitDiagRequest(ctx, "网络抖动", "zhangsan"); err == nil || !strings.Contains(err.Error(), "rate_limited") {
		t.Fatalf("expected rate_limited error, got: %v", err)
	}

	// 5. Timeout waiting for diag_request_ack
	if _, err := client.SubmitDiagRequest(ctx, "超时测试", "zhangsan"); err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("expected timeout error, got: %v", err)
	}

	select {
	case err := <-hubErrCh:
		if err != nil {
			t.Fatalf("mock hub verification failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for mock hub completion")
	}
}
