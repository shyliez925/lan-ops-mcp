package runbook

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lan-ops-mcp/agent/internal/config"
	"lan-ops-mcp/agent/internal/diag"
)

// PlatformOps abstracts OS-specific deterministic remediation calls.
type PlatformOps interface {
	RestartService(serviceName string) (string, error)
	FlushDNS() (string, error)
	ResetProxy() (string, error)
	RemapShare(drive, uncPath string) (string, error)
}

// Executor runs strictly whitelisted deterministic remediation actions
// and Hub-approved L2 shell commands (guarded by L3 absolute redlines).
type Executor struct {
	cfg       *config.Config
	inspector *diag.Inspector
	ops       PlatformOps
}

// NewExecutor creates a new runbook Executor.
func NewExecutor(cfg *config.Config, inspector *diag.Inspector) *Executor {
	return &Executor{
		cfg:       cfg,
		inspector: inspector,
		ops:       defaultPlatformOps(),
	}
}

// SetPlatformOps overrides the platform operations (intended for unit testing).
func (e *Executor) SetPlatformOps(ops PlatformOps) {
	if ops != nil {
		e.ops = ops
	}
}

// CanHandle returns true if the method is a supported runbook remediation action.
func (e *Executor) CanHandle(method string) bool {
	switch method {
	case "restart_service",
		"network_repair",
		"clear_client_cache",
		"collect_diag_bundle",
		"exec_shell":
		return true
	default:
		return false
	}
}

// Dispatch routes an RPC method to the corresponding runbook remediation action.
func (e *Executor) Dispatch(method string, rawParams json.RawMessage) (interface{}, error) {
	switch method {
	case "restart_service":
		var p RestartServiceParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return e.RestartService(p)
	case "network_repair":
		var p NetworkRepairParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return e.NetworkRepair(p)
	case "clear_client_cache":
		var p ClearClientCacheParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return e.ClearClientCache(p)
	case "collect_diag_bundle":
		var p CollectDiagBundleParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return e.CollectDiagBundle(p)
	case "exec_shell":
		var p ExecShellParams
		if err := unmarshalParams(rawParams, &p); err != nil {
			return nil, err
		}
		return e.ExecShell(p)
	default:
		return nil, fmt.Errorf("remediation action %q is not whitelisted", method)
	}
}

// RestartServiceParams defines input for restart_service.
type RestartServiceParams struct {
	ServiceName string `json:"service_name"`
	ServiceID   string `json:"service_id,omitempty"`
}

// RestartServiceResult defines output for restart_service.
type RestartServiceResult struct {
	ServiceName string `json:"service_name"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
}

// RestartService restarts a service ONLY if it is in cfg.AllowedServices.
func (e *Executor) RestartService(p RestartServiceParams) (*RestartServiceResult, error) {
	if e.cfg == nil {
		return nil, errors.New("agent config not initialized")
	}
	svc := strings.TrimSpace(p.ServiceName)
	if svc == "" {
		svc = strings.TrimSpace(p.ServiceID)
	}
	if svc == "" {
		return nil, errors.New("service_name is required")
	}
	if !e.cfg.IsServiceAllowed(svc) {
		return nil, fmt.Errorf("service %q is not in allowed_services whitelist", svc)
	}
	detail, err := e.ops.RestartService(svc)
	if err != nil {
		return nil, fmt.Errorf("restart service %q: %w", svc, err)
	}
	return &RestartServiceResult{
		ServiceName: svc,
		Status:      "restarted",
		Detail:      detail,
	}, nil
}

// NetworkRepairParams defines input for network_repair.
type NetworkRepairParams struct {
	Action string `json:"action"`          // flush_dns | reset_proxy | remap_share
	Drive  string `json:"drive,omitempty"` // required only for remap_share (must be in AllowedShareMappings)
}

// NetworkRepairResult defines output for network_repair.
type NetworkRepairResult struct {
	Action string `json:"action"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// NetworkRepair runs one of the 3 strictly whitelisted network repair actions.
func (e *Executor) NetworkRepair(p NetworkRepairParams) (*NetworkRepairResult, error) {
	action := strings.ToLower(strings.TrimSpace(p.Action))
	switch action {
	case "flush_dns":
		detail, err := e.ops.FlushDNS()
		if err != nil {
			return nil, err
		}
		return &NetworkRepairResult{Action: action, Status: "completed", Detail: detail}, nil

	case "reset_proxy":
		detail, err := e.ops.ResetProxy()
		if err != nil {
			return nil, err
		}
		return &NetworkRepairResult{Action: action, Status: "completed", Detail: detail}, nil

	case "remap_share":
		if e.cfg == nil {
			return nil, errors.New("agent config not initialized")
		}
		drive := strings.TrimSpace(p.Drive)
		if drive == "" {
			if len(e.cfg.AllowedShareMappings) == 1 {
				for k := range e.cfg.AllowedShareMappings {
					drive = k
				}
			} else {
				return nil, errors.New("drive is required for remap_share")
			}
		}
		uncPath, ok := e.cfg.AllowedShareMappings[drive]
		if !ok || strings.TrimSpace(uncPath) == "" {
			return nil, fmt.Errorf("share drive %q is not in allowed_share_mappings whitelist", drive)
		}
		detail, err := e.ops.RemapShare(drive, uncPath)
		if err != nil {
			return nil, err
		}
		return &NetworkRepairResult{Action: action, Status: "completed", Detail: detail}, nil

	default:
		return nil, fmt.Errorf("network_repair action %q is not allowed (must be flush_dns, reset_proxy, or remap_share)", p.Action)
	}
}

// ClearClientCacheParams defines input for clear_client_cache.
type ClearClientCacheParams struct {
	CacheKey string `json:"cache_key"`
	AppID    string `json:"app_id,omitempty"`
}

// ClearClientCacheResult defines output for clear_client_cache.
type ClearClientCacheResult struct {
	CacheKey     string `json:"cache_key"`
	RemovedItems int    `json:"removed_items"`
	FreedBytes   int64  `json:"freed_bytes"`
}

// ClearClientCache cleans ONLY the contents inside a predefined whitelisted safe cache subdirectory.
func (e *Executor) ClearClientCache(p ClearClientCacheParams) (*ClearClientCacheResult, error) {
	if e.cfg == nil {
		return nil, errors.New("agent config not initialized")
	}
	key := strings.TrimSpace(p.CacheKey)
	if key == "" {
		key = strings.TrimSpace(p.AppID)
	}
	if key == "" {
		return nil, errors.New("cache_key is required")
	}
	rawDir, ok := e.cfg.AllowedCacheDirs[key]
	if !ok || strings.TrimSpace(rawDir) == "" {
		return nil, fmt.Errorf("cache_key %q is not in allowed_cache_dirs whitelist", key)
	}
	if isDangerousRootPath(rawDir) {
		return nil, fmt.Errorf("refusing to clear unsafe root/system path %q", rawDir)
	}

	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return nil, fmt.Errorf("resolve cache dir: %w", err)
	}
	if isDangerousRootPath(absDir) {
		return nil, fmt.Errorf("refusing to clear unsafe root/system path %q", absDir)
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, fmt.Errorf("cache dir unavailable: %w", err)
	}
	if isDangerousRootPath(realDir) {
		return nil, fmt.Errorf("refusing to clear unsafe resolved path %q", realDir)
	}

	st, err := os.Stat(realDir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("whitelisted cache target is not a directory")
	}

	entries, err := os.ReadDir(realDir)
	if err != nil {
		return nil, err
	}

	removed := 0
	var freed int64
	for _, entry := range entries {
		child := filepath.Join(realDir, entry.Name())
		freed += dirSize(child)
		if err := os.RemoveAll(child); err != nil {
			return nil, fmt.Errorf("remove cache entry %q: %w", entry.Name(), err)
		}
		removed++
	}

	return &ClearClientCacheResult{
		CacheKey:     key,
		RemovedItems: removed,
		FreedBytes:   freed,
	}, nil
}

// CollectDiagBundleParams defines input for collect_diag_bundle.
// The hub sends {scope, max_age_hours}; the legacy fields remain accepted so older
// hubs and direct RPC callers keep working.
type CollectDiagBundleParams struct {
	Scope       string   `json:"scope,omitempty"`         // "basic" | "network" | "logs" | "full"
	MaxAgeHours int      `json:"max_age_hours,omitempty"` // 1..168: how far back logs may reach
	TicketID    string   `json:"ticket_id,omitempty"`
	AppIDs      []string `json:"app_ids,omitempty"`
	LogLines    int      `json:"log_lines,omitempty"`
}

// CollectDiagBundleResult defines output for collect_diag_bundle.
type CollectDiagBundleResult struct {
	TicketID       string                 `json:"ticket_id,omitempty"`
	GeneratedAt    string                 `json:"generated_at"`
	Format         string                 `json:"format"`
	FilesIncluded  []string               `json:"files_included"`
	SizeBytes      int                    `json:"size_bytes"`
	BundleZipB64   string                 `json:"bundle_zip_base64"`
	HealthSnapshot *diag.HostHealthResult `json:"health_snapshot"`
}

// CollectDiagBundle packages host health snapshot and recent whitelisted logs into a zip archive.
func (e *Executor) CollectDiagBundle(p CollectDiagBundleParams) (*CollectDiagBundleResult, error) {
	if e.inspector == nil {
		return nil, errors.New("diagnostic inspector not initialized")
	}
	lines := p.LogLines
	if lines <= 0 {
		lines = 50
	}
	if lines > diag.MaxTailLines {
		lines = diag.MaxTailLines
	}

	health, err := e.inspector.GetHostHealth()
	if err != nil {
		return nil, fmt.Errorf("collect health snapshot: %w", err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var filesIncluded []string

	// 1. Add health.json
	healthBytes, err := json.MarshalIndent(health, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := addZipFile(zw, "health.json", healthBytes); err != nil {
		return nil, err
	}
	filesIncluded = append(filesIncluded, "health.json")

	// 2. Add whitelisted app logs (single-file entries or requested app_ids)
	appIDs := p.AppIDs
	if len(appIDs) == 0 && e.cfg != nil {
		for id := range e.cfg.LogPaths {
			appIDs = append(appIDs, id)
		}
	}
	for _, appID := range appIDs {
		if e.cfg == nil {
			continue
		}
		logPath, ok := e.cfg.LogPaths[appID]
		if !ok {
			continue
		}
		st, err := os.Stat(logPath)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			res, err := e.inspector.TailAppLogs(diag.TailAppLogsParams{
				AppID: appID,
				Lines: lines,
			})
			if err == nil {
				name := fmt.Sprintf("logs/%s.log", sanitizeZipName(appID))
				if err := addZipFile(zw, name, []byte(strings.Join(res.Lines, "\n"))); err == nil {
					filesIncluded = append(filesIncluded, name)
				}
			}
		} else {
			entries, err := os.ReadDir(logPath)
			if err != nil {
				continue
			}
			count := 0
			for _, ent := range entries {
				if ent.IsDir() || count >= 5 {
					continue
				}
				res, err := e.inspector.TailAppLogs(diag.TailAppLogsParams{
					AppID: appID,
					File:  ent.Name(),
					Lines: lines,
				})
				if err == nil {
					name := fmt.Sprintf("logs/%s/%s", sanitizeZipName(appID), sanitizeZipName(ent.Name()))
					if err := addZipFile(zw, name, []byte(strings.Join(res.Lines, "\n"))); err == nil {
						filesIncluded = append(filesIncluded, name)
						count++
					}
				}
			}
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalize diag zip: %w", err)
	}

	rawZip := buf.Bytes()
	return &CollectDiagBundleResult{
		TicketID:       p.TicketID,
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		Format:         "zip",
		FilesIncluded:  filesIncluded,
		SizeBytes:      len(rawZip),
		BundleZipB64:   base64.StdEncoding.EncodeToString(rawZip),
		HealthSnapshot: health,
	}, nil
}

func addZipFile(zw *zip.Writer, name string, data []byte) error {
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func sanitizeZipName(s string) string {
	s = strings.ReplaceAll(s, "..", "_")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	return s
}

// isDangerousRootPath returns true if p is a filesystem root, drive root, UNC root,
// system directory, or top-level non-subdirectory path that must never be cleared.
func isDangerousRootPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || trimmed == "." || trimmed == "/" || trimmed == `\` {
		return true
	}

	// Detect UNC roots (e.g. \\server, \\server\, \\server\share, \\server\share\)
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, "//") {
		normUNC := strings.ReplaceAll(trimmed, `\`, "/")
		parts := splitNonEmpty(normUNC, "/")
		// A UNC root (\\server or \\server\share) has <= 2 components; require an explicit subdirectory beneath the share.
		if len(parts) <= 2 {
			return true
		}
		return false
	}

	// Normalize separators to '/' for consistent cross-platform checking.
	norm := strings.ReplaceAll(trimmed, `\`, "/")
	for strings.Contains(norm, "//") {
		norm = strings.ReplaceAll(norm, "//", "/")
	}
	if len(norm) > 1 {
		norm = strings.TrimRight(norm, "/")
	}
	if norm == "" || norm == "." || norm == "/" {
		return true
	}

	lower := strings.ToLower(norm)

	// Windows drive root (e.g. C:, C:\)
	if len(lower) == 2 && lower[1] == ':' {
		return true
	}

	// Exact forbidden system / root directories
	forbiddenExact := []string{
		"/etc", "/usr", "/bin", "/sbin", "/var", "/home", "/root",
		"/opt", "/boot", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run", "/tmp",
		"c:/windows", "c:/windows/system32", "c:/program files", "c:/program files (x86)",
		"c:/users", "c:/programdata",
	}
	for _, f := range forbiddenExact {
		if lower == f {
			return true
		}
	}

	// Forbidden system subtrees (never allow clearing any subdirectory under core OS dirs)
	forbiddenSubtrees := []string{
		"/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/lib/", "/lib64/",
		"/proc/", "/sys/", "/dev/",
		"c:/windows/", "c:/program files/", "c:/program files (x86)/",
	}
	for _, prefix := range forbiddenSubtrees {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	// Enforce explicit non-system subdirectory (at least 2 path components below root/drive)
	if len(lower) >= 3 && lower[1] == ':' && lower[2] == '/' {
		parts := splitNonEmpty(lower[3:], "/")
		if len(parts) < 2 {
			return true
		}
		return false
	}
	if strings.HasPrefix(lower, "/") {
		parts := splitNonEmpty(lower[1:], "/")
		if len(parts) < 2 {
			return true
		}
	}

	return false
}

func splitNonEmpty(s, sep string) []string {
	raw := strings.Split(s, sep)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if item != "" && item != "." {
			out = append(out, item)
		}
	}
	return out
}

func dirSize(path string) int64 {
	var total int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func unmarshalParams(raw json.RawMessage, dst interface{}) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}
	return nil
}
