package diag

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
)

func TestGetHostHealth(t *testing.T) {
	cfg := config.Default()
	cfg.HostID = "test-node-01"
	ins := NewInspector(cfg, auth.NewSessionManager(15*time.Minute, nil))

	res, err := ins.GetHostHealth()
	if err != nil {
		t.Fatalf("GetHostHealth failed: %v", err)
	}
	if res.HostID != "test-node-01" || res.CPUCores <= 0 || res.OS == "" {
		t.Fatalf("unexpected health result: %+v", res)
	}
}

func TestCheckNetworkReachability(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ins := NewInspector(config.Default(), nil)

	okRes, err := ins.CheckNetworkReachability(NetworkReachabilityParams{
		Host:      "127.0.0.1",
		Port:      tcpAddr.Port,
		TimeoutMS: 2000,
	})
	if err != nil {
		t.Fatalf("CheckNetworkReachability error: %v", err)
	}
	if !okRes.Reachable {
		t.Fatalf("expected reachable=true, got %+v", okRes)
	}

	// Unreachable closed port
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	failRes, err := ins.CheckNetworkReachability(NetworkReachabilityParams{
		Host:      "127.0.0.1",
		Port:      closedPort,
		TimeoutMS: 500,
	})
	if err != nil {
		t.Fatalf("expected non-fatal unreachable result, got error: %v", err)
	}
	if failRes.Reachable {
		t.Fatalf("expected reachable=false on closed port, got %+v", failRes)
	}
}

func TestInspectProcessesServices(t *testing.T) {
	cfg := config.Default()
	cfg.AllowedServices = []string{"Spooler"}
	ins := NewInspector(cfg, nil)

	res, err := ins.InspectProcessesServices(InspectProcessesParams{Type: "all"})
	if err != nil {
		t.Fatalf("InspectProcessesServices failed: %v", err)
	}
	if len(res.Processes) == 0 {
		t.Fatalf("expected at least one running process, got 0")
	}
}

func TestTailAppLogsWhitelistAndPathTraversal(t *testing.T) {
	tmp := t.TempDir()
	logDir := filepath.Join(tmp, "app_logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret-outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write 350 lines to verify 300-line cap
	var sb strings.Builder
	for i := 1; i <= 350; i++ {
		sb.WriteString(fmt.Sprintf("line-%03d\n", i))
	}
	logFile := filepath.Join(logDir, "erp.log")
	if err := os.WriteFile(logFile, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.LogPaths["erp"] = logDir
	ins := NewInspector(cfg, nil)

	// 1. Unwhitelisted app_id must be rejected
	if _, err := ins.TailAppLogs(TailAppLogsParams{AppID: "unknown_app", File: "erp.log"}); err == nil {
		t.Fatal("expected unwhitelisted app_id to be rejected")
	}

	// 2. Path traversal '..' must be blocked
	for _, bad := range []string{"../secret.txt", "..\\secret.txt", "/etc/passwd", "sub/../../secret.txt"} {
		if _, err := ins.TailAppLogs(TailAppLogsParams{AppID: "erp", File: bad}); err == nil {
			t.Fatalf("expected path traversal %q to be blocked", bad)
		}
	}

	// 3. Valid tail capped at 300 lines even when requesting 500
	res, err := ins.TailAppLogs(TailAppLogsParams{AppID: "erp", File: "erp.log", Lines: 500})
	if err != nil {
		t.Fatalf("TailAppLogs valid call failed: %v", err)
	}
	if res.LineCount != 300 {
		t.Fatalf("expected line count capped at 300, got %d", res.LineCount)
	}
	if res.Lines[0] != "line-051" || res.Lines[299] != "line-350" {
		t.Fatalf("unexpected tail range: first=%q last=%q", res.Lines[0], res.Lines[299])
	}
}

func TestReadAppConfigRedactionAndWhitelist(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "client.ini")
	content := strings.Join([]string{
		"server=10.10.1.50",
		"db_password=SuperSecretValue123",
		"api_secret=my-hidden-secret",
		"timeout=30",
	}, "\n")
	if err := os.WriteFile(cfgFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.ConfigPaths["erp_ini"] = cfgFile
	ins := NewInspector(cfg, nil)

	// Unwhitelisted key blocked
	if _, err := ins.ReadAppConfig(ReadAppConfigParams{ConfigKey: "other_ini"}); err == nil {
		t.Fatal("expected unwhitelisted config_key to be rejected")
	}

	res, err := ins.ReadAppConfig(ReadAppConfigParams{ConfigKey: "erp_ini"})
	if err != nil {
		t.Fatalf("ReadAppConfig failed: %v", err)
	}
	if res.RedactedLines != 2 {
		t.Fatalf("expected 2 redacted lines, got %d", res.RedactedLines)
	}
	if strings.Contains(res.Content, "SuperSecretValue123") || strings.Contains(res.Content, "my-hidden-secret") {
		t.Fatalf("sensitive values leaked in output: %s", res.Content)
	}
	if !strings.Contains(res.Content, "server=10.10.1.50") || !strings.Contains(res.Content, "timeout=30") {
		t.Fatalf("non-sensitive lines missing: %s", res.Content)
	}
}

func TestQueryWindowsEventsAndOCRConfirmation(t *testing.T) {
	sessions := auth.NewSessionManager(15*time.Minute, nil)
	ins := NewInspector(config.Default(), sessions)

	evRes, err := ins.QueryWindowsEvents(QueryWindowsEventsParams{LogName: "Application", Minutes: 15})
	if err != nil {
		t.Fatalf("QueryWindowsEvents failed: %v", err)
	}
	if evRes.LogName != "Application" || evRes.QueryWindowMinutes != 15 {
		t.Fatalf("unexpected events result: %+v", evRes)
	}

	// OCR without secondary confirmation must fail
	if _, err := ins.CaptureErrorWindowOCR(CaptureOCRParams{UserConfirmed: false}); err == nil {
		t.Fatal("expected OCR capture without secondary confirmation to fail")
	}

	// OCR with local confirmation succeeds once
	sessions.SetOCRConfirmed(true)
	ocrRes, err := ins.CaptureErrorWindowOCR(CaptureOCRParams{UserConfirmed: false})
	if err != nil {
		t.Fatalf("expected OCR capture with local confirmation to succeed, got: %v", err)
	}
	if !ocrRes.Confirmed {
		t.Fatalf("expected confirmed=true, got %+v", ocrRes)
	}
	// One-time flag should be consumed
	if _, err := ins.CaptureErrorWindowOCR(CaptureOCRParams{UserConfirmed: false}); err == nil {
		t.Fatal("expected one-time OCR confirmation to be consumed")
	}
}
