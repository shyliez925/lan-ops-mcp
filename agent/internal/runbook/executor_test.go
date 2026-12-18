package runbook

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"lan-ops-mcp/agent/internal/config"
	"lan-ops-mcp/agent/internal/diag"
)

type mockPlatformOps struct {
	restarted []string
	flushed   bool
	resetProx bool
	remapped  string
}

func (m *mockPlatformOps) RestartService(name string) (string, error) {
	m.restarted = append(m.restarted, name)
	return "mock restarted " + name, nil
}
func (m *mockPlatformOps) FlushDNS() (string, error) {
	m.flushed = true
	return "mock dns flushed", nil
}
func (m *mockPlatformOps) ResetProxy() (string, error) {
	m.resetProx = true
	return "mock proxy reset", nil
}
func (m *mockPlatformOps) RemapShare(drive, unc string) (string, error) {
	m.remapped = drive + "->" + unc
	return "mock remapped " + m.remapped, nil
}

func TestRestartServiceWhitelist(t *testing.T) {
	cfg := config.Default()
	cfg.AllowedServices = []string{"Spooler", "CorpERPAgent"}
	exec := NewExecutor(cfg, diag.NewInspector(cfg, nil))
	mock := &mockPlatformOps{}
	exec.SetPlatformOps(mock)

	// Non-whitelisted service must be rejected
	if _, err := exec.RestartService(RestartServiceParams{ServiceName: "WinDefend"}); err == nil {
		t.Fatal("expected non-whitelisted service to be rejected")
	}
	if _, err := exec.RestartService(RestartServiceParams{ServiceName: "Spooler && calc.exe"}); err == nil {
		t.Fatal("expected command-injection service name to be rejected")
	}

	// Whitelisted service succeeds
	res, err := exec.RestartService(RestartServiceParams{ServiceName: "Spooler"})
	if err != nil {
		t.Fatalf("expected whitelisted service restart to succeed: %v", err)
	}
	if res.Status != "restarted" || len(mock.restarted) != 1 || mock.restarted[0] != "Spooler" {
		t.Fatalf("unexpected restart result: %+v", res)
	}
}

func TestNetworkRepairWhitelist(t *testing.T) {
	cfg := config.Default()
	cfg.AllowedShareMappings["Z:"] = `\\fileserver\share`
	exec := NewExecutor(cfg, diag.NewInspector(cfg, nil))
	mock := &mockPlatformOps{}
	exec.SetPlatformOps(mock)

	// Arbitrary or non-whitelisted action rejected
	for _, bad := range []string{"exec_shell", "flush_dns; rm -rf /", "iptables_flush", ""} {
		if _, err := exec.NetworkRepair(NetworkRepairParams{Action: bad}); err == nil {
			t.Fatalf("expected invalid network_repair action %q to be rejected", bad)
		}
	}

	if _, err := exec.NetworkRepair(NetworkRepairParams{Action: "flush_dns"}); err != nil || !mock.flushed {
		t.Fatalf("flush_dns failed: %v", err)
	}
	if _, err := exec.NetworkRepair(NetworkRepairParams{Action: "reset_proxy"}); err != nil || !mock.resetProx {
		t.Fatalf("reset_proxy failed: %v", err)
	}
	// Non-whitelisted share drive rejected
	if _, err := exec.NetworkRepair(NetworkRepairParams{Action: "remap_share", Drive: "X:"}); err == nil {
		t.Fatal("expected non-whitelisted share drive X: to be rejected")
	}
	// Whitelisted share drive succeeds
	if _, err := exec.NetworkRepair(NetworkRepairParams{Action: "remap_share", Drive: "Z:"}); err != nil {
		t.Fatalf("remap_share failed: %v", err)
	}
	if mock.remapped != `Z:->\\fileserver\share` {
		t.Fatalf("unexpected remap detail: %q", mock.remapped)
	}
}

func TestUnixPlatformOpsReturnExplicitErrorsWhenMissingDeps(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-specific test")
	}
	t.Setenv("PATH", "")
	ops := defaultPlatformOps()

	if _, err := ops.RestartService("Spooler"); err == nil {
		t.Fatal("expected RestartService to return error when systemctl is missing")
	}
	if _, err := ops.FlushDNS(); err == nil {
		t.Fatal("expected FlushDNS to return error when resolvectl is missing")
	}
	if _, err := ops.ResetProxy(); err == nil {
		t.Fatal("expected ResetProxy to return explicit error on unix")
	}
	if _, err := ops.RemapShare("Z:", `\\fileserver\share`); err == nil {
		t.Fatal("expected RemapShare to return explicit error on unix")
	}
}

func TestDangerousRootPathProtection(t *testing.T) {
	dangerous := []string{
		"/",
		`\`,
		"C:\\",
		"C:",
		`C:\Windows`,
		`C:\Windows\System32`,
		`C:\Windows\Temp`,
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		`C:\Program Files (x86)\Vendor`,
		`C:\Users`,
		`C:\ProgramData`,
		"/etc",
		"/etc/nginx",
		"/opt",
		"/boot",
		"/lib",
		"/lib64",
		"/usr/local",
		"/tmp",
		"/topdir",
		`D:\topdir`,
		`\\fileserver`,
		`\\fileserver\share`,
		`\\fileserver\share\`,
	}
	for _, p := range dangerous {
		if !isDangerousRootPath(p) {
			t.Errorf("expected path %q to be classified as dangerous", p)
		}
	}

	safe := []string{
		`C:\ProgramData\CorpERP\cache`,
		`C:\Users\alice\AppData\Local\CorpERP\cache`,
		"/var/cache/corperp",
		"/tmp/test-run/erp_cache",
		`\\fileserver\share\corperp\cache`,
	}
	for _, p := range safe {
		if isDangerousRootPath(p) {
			t.Errorf("expected explicit non-system subdir %q to be allowed", p)
		}
	}
}

func TestClearClientCacheWhitelist(t *testing.T) {
	tmp := t.TempDir()
	cacheDir := filepath.Join(tmp, "erp_cache")
	if err := os.MkdirAll(filepath.Join(cacheDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "a.tmp"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "sub", "b.tmp"), []byte("67890"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.AllowedCacheDirs["erp_cache"] = cacheDir
	exec := NewExecutor(cfg, diag.NewInspector(cfg, nil))

	// Non-whitelisted cache_key rejected
	if _, err := exec.ClearClientCache(ClearClientCacheParams{CacheKey: "system32"}); err == nil {
		t.Fatal("expected non-whitelisted cache_key to be rejected")
	}

	res, err := exec.ClearClientCache(ClearClientCacheParams{CacheKey: "erp_cache"})
	if err != nil {
		t.Fatalf("ClearClientCache failed: %v", err)
	}
	if res.RemovedItems != 2 || res.FreedBytes != 10 {
		t.Fatalf("unexpected cache clear result: %+v", res)
	}
	// Parent cache directory itself must still exist
	if st, err := os.Stat(cacheDir); err != nil || !st.IsDir() {
		t.Fatalf("expected cacheDir itself to remain intact")
	}
}

func TestCollectDiagBundleAndUnknownMethodRejection(t *testing.T) {
	tmp := t.TempDir()
	logFile := filepath.Join(tmp, "oa.log")
	if err := os.WriteFile(logFile, []byte("info boot\nerror timeout\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.LogPaths["oa"] = logFile
	ins := diag.NewInspector(cfg, nil)
	exec := NewExecutor(cfg, ins)

	// Unknown / arbitrary shell method must be rejected
	if _, err := exec.Dispatch("run_shell", nil); err == nil {
		t.Fatal("expected non-whitelisted run_shell method to be rejected")
	}

	res, err := exec.CollectDiagBundle(CollectDiagBundleParams{LogLines: 20})
	if err != nil {
		t.Fatalf("CollectDiagBundle failed: %v", err)
	}
	rawZip, err := base64.StdEncoding.DecodeString(res.BundleZipB64)
	if err != nil {
		t.Fatalf("decode base64 zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		t.Fatalf("open zip archive: %v", err)
	}

	foundHealth := false
	foundLog := false
	for _, f := range zr.File {
		if f.Name == "health.json" {
			foundHealth = true
		}
		if f.Name == "logs/oa.log" {
			foundLog = true
		}
	}
	if !foundHealth || !foundLog {
		t.Fatalf("expected health.json and logs/oa.log in diag bundle, got files: %v", res.FilesIncluded)
	}
}
