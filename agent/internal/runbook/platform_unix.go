//go:build !windows

package runbook

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

type unixPlatformOps struct{}

func defaultPlatformOps() PlatformOps {
	return &unixPlatformOps{}
}

func (u *unixPlatformOps) RestartService(serviceName string) (string, error) {
	// Deterministic fixed binary call with a single whitelisted service argument (never a shell).
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return "", fmt.Errorf("restart_service unavailable: systemctl binary not found: %w", err)
	}
	out, err := exec.Command(path, "restart", serviceName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl restart failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("systemctl restarted %s", serviceName), nil
}

func (u *unixPlatformOps) FlushDNS() (string, error) {
	path, err := exec.LookPath("resolvectl")
	if err != nil {
		return "", fmt.Errorf("flush_dns unavailable: resolvectl binary not found: %w", err)
	}
	out, err := exec.Command(path, "flush-caches").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("resolvectl flush-caches failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return "resolvectl flush-caches succeeded: " + strings.TrimSpace(string(out)), nil
}

func (u *unixPlatformOps) ResetProxy() (string, error) {
	return "", errors.New("reset_proxy is not supported on unix/linux endpoints (missing Windows netsh dependency)")
}

func (u *unixPlatformOps) RemapShare(drive, uncPath string) (string, error) {
	return "", fmt.Errorf("remap_share (%s -> %s) is not supported on unix/linux endpoints (missing Windows net.exe dependency)", drive, uncPath)
}
