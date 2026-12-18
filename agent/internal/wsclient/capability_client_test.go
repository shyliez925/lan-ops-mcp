package wsclient

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

func TestWSClientManagedOnInstallEd25519CapabilityToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	done := make(chan error, 1)

	wsURL, closeHub := startMockHub(t, func(req *http.Request, conn net.Conn, br *bufio.Reader) {
		// 1. Expect register
		raw1, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var reg RegisterMessage
		if err := json.Unmarshal(raw1, &reg); err != nil || reg.Type != "register" || reg.HostID != "node-ed25519" {
			done <- fmt.Errorf("unexpected register: %s", string(raw1))
			return
		}

		// 2. Expect heartbeat with authorized=true immediately (no local employee session grant!)
		rawHB, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var hb HeartbeatMessage
		if err := json.Unmarshal(rawHB, &hb); err != nil || hb.Type != "heartbeat" || !hb.Authorized {
			done <- fmt.Errorf("expected authorized=true heartbeat in managed-on-install mode, got: %s", string(rawHB))
			return
		}

		// 3. RPC without capability_token MUST fail
		missingReq, _ := json.Marshal(RPCRequest{
			Type:   "rpc_request",
			ReqID:  "req-missing",
			Method: "get_host_health",
		})
		_ = serverWriteText(conn, missingReq)
		rawResp1, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp1 RPCResponse
		if err := json.Unmarshal(rawResp1, &resp1); err != nil || resp1.OK || resp1.Error != "capability_token_missing" {
			done <- fmt.Errorf("expected capability_token_missing, got: %s", string(rawResp1))
			return
		}

		// 4. Valid read_only Ed25519 capability token succeeds without any session_token
		roTok, _ := auth.SignCapabilityToken(priv, auth.CapabilityPayload{
			HostID: "node-ed25519",
			Scope:  auth.ScopeReadOnly,
			Method: "get_host_health",
			Exp:    time.Now().Add(60 * time.Second).Unix(),
		})
		roReq, _ := json.Marshal(RPCRequest{
			Type:            "rpc_request",
			ReqID:           "req-ro-ok",
			Method:          "get_host_health",
			CapabilityToken: roTok,
		})
		_ = serverWriteText(conn, roReq)
		rawResp2, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp2 RPCResponse
		if err := json.Unmarshal(rawResp2, &resp2); err != nil || !resp2.OK || resp2.ReqID != "req-ro-ok" {
			done <- fmt.Errorf("expected read_only RPC to succeed, got: %s", string(rawResp2))
			return
		}

		// 5. Valid exec_approved Ed25519 capability token succeeds once, then replay is rejected
		execParams := json.RawMessage(`{"shell":"sh","command":"echo ok"}`)
		cmdHash, _ := auth.ComputeCmdSHA256("runbook.exec_shell", execParams)
		execTok, _ := auth.SignCapabilityToken(priv, auth.CapabilityPayload{
			HostID:    "node-ed25519",
			Scope:     auth.ScopeExecApproved,
			Method:    "runbook.exec_shell",
			CmdSHA256: cmdHash,
			JTI:       "jti-ws-1",
			Exp:       time.Now().Add(60 * time.Second).Unix(),
		})
		execReq, _ := json.Marshal(RPCRequest{
			Type:            "rpc_request",
			ReqID:           "req-exec-1",
			Method:          "runbook.exec_shell",
			Params:          execParams,
			CapabilityToken: execTok,
		})
		_ = serverWriteText(conn, execReq)
		rawResp3, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp3 RPCResponse
		if err := json.Unmarshal(rawResp3, &resp3); err != nil || !resp3.OK || resp3.ReqID != "req-exec-1" {
			done <- fmt.Errorf("expected exec_approved RPC to succeed, got: %s", string(rawResp3))
			return
		}

		// Replay same token -> must fail with capability_jti_replayed
		replayReq, _ := json.Marshal(RPCRequest{
			Type:            "rpc_request",
			ReqID:           "req-exec-replay",
			Method:          "runbook.exec_shell",
			Params:          execParams,
			CapabilityToken: execTok,
		})
		_ = serverWriteText(conn, replayReq)
		rawResp4, err := serverReadText(br)
		if err != nil {
			done <- err
			return
		}
		var resp4 RPCResponse
		if err := json.Unmarshal(rawResp4, &resp4); err != nil || resp4.OK || !strings.Contains(resp4.Error, "replayed") {
			done <- fmt.Errorf("expected replay to fail with capability_jti_replayed, got: %s", string(rawResp4))
			return
		}

		done <- nil
	})
	defer closeHub()

	cfg := config.Default()
	cfg.HubURL = wsURL
	cfg.HostID = "node-ed25519"
	cfg.HubEd25519PublicKey = pubB64
	cfg.HeartbeatIntervalSec = 1

	// Intentionally pass nil SessionManager to prove no local employee popup/session is needed!
	client := NewClient(cfg, nil, func(method string, params json.RawMessage) (interface{}, error) {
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
			t.Fatalf("managed-on-install Ed25519 test failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for managed-on-install Ed25519 test")
	}
}
