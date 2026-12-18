package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"lan-ops-mcp/agent/internal/auth"
	"lan-ops-mcp/agent/internal/config"
	"lan-ops-mcp/agent/internal/diag"
	"lan-ops-mcp/agent/internal/runbook"
	"lan-ops-mcp/agent/internal/wsclient"
)

func main() {
	configPath := flag.String("config", "", "Path to JSON or YAML configuration file")
	hubURL := flag.String("hub", "", "Override Ops-MCP Hub WebSocket URL (ws:// or wss://)")
	hostID := flag.String("host-id", "", "Override host_id registered with Hub")
	dept := flag.String("dept", "", "Override department name")
	localAddr := flag.String("local-addr", "", "Override loopback local control address (default 127.0.0.1:19876)")
	autoAuthorize := flag.Bool("auto-authorize", false, "Test mode only: automatically grant a 15-minute authorization session on startup")
	showVersion := flag.Bool("version", false, "Print ops-agent version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("ops-agent %s\n", config.AgentVersion)
		return
	}

	logger := log.New(os.Stdout, "[ops-agent] ", log.LstdFlags)

	var cfg *config.Config
	var err error
	if *configPath != "" {
		cfg, err = config.Load(*configPath)
		if err != nil {
			logger.Fatalf("failed to load config: %v", err)
		}
	} else {
		cfg = config.Default()
	}

	if *hubURL != "" {
		cfg.HubURL = *hubURL
	}
	if *hostID != "" {
		cfg.HostID = *hostID
	}
	if *dept != "" {
		cfg.Dept = *dept
	}
	if *localAddr != "" {
		cfg.LocalControlAddr = *localAddr
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		logger.Fatalf("invalid configuration: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ttl := time.Duration(cfg.SessionTTLMinutes) * time.Minute
	sessions := auth.NewSessionManager(ttl, nil)
	inspector := diag.NewInspector(cfg, sessions)
	executor := runbook.NewExecutor(cfg, inspector)

	dispatchRPC := func(method string, params json.RawMessage) (interface{}, error) {
		if inspector.CanHandle(method) {
			return inspector.Dispatch(method, params)
		}
		rbMethod := strings.TrimPrefix(method, "runbook.")
		if executor.CanHandle(rbMethod) {
			return executor.Dispatch(rbMethod, params)
		}
		return nil, fmt.Errorf("unsupported rpc method: %s", method)
	}

	client := wsclient.NewClient(cfg, sessions, dispatchRPC, logger)
	sessions.SetOnChange(func(ev auth.UpdateEvent) {
		logger.Printf("local authorization updated: action=%s user=%s", ev.Action, ev.User)
		client.NotifySessionUpdate(ev)
	})

	_, ln, err := sessions.StartLocalControlServer(ctx, cfg.LocalControlAddr)
	if err != nil {
		logger.Fatalf("failed to start local control server: %v", err)
	}
	logger.Printf("local employee authorization control listening on http://%s", ln.Addr().String())

	if *autoAuthorize {
		snap, err := sessions.Grant("auto-test-user", ttl)
		if err != nil {
			logger.Fatalf("auto-authorize failed: %v", err)
		}
		logger.Printf("[TEST MODE] auto-authorized session_hint=%s expires_at=%s", snap.SessionHint(), snap.ExpiresAtRFC3339())
	}

	if err := client.Run(ctx); err != nil && err != context.Canceled {
		logger.Fatalf("hub client exited with error: %v", err)
	}
	logger.Printf("ops-agent stopped cleanly")
}
