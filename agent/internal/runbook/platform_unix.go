//go:build !windows

package runbook

import (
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
		return fmt.Sprintf("linux test mode: systemctl not present, simulated restart for %s", serviceName), nil
	}
	out, err := exec.Command(path, "restart", serviceName).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl restart failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("systemctl restarted %s", serviceName), nil
}

func (u *unixPlatformOps) FlushDNS() (string, error) {
	if path, err := exec.LookPath("resolvectl"); err == nil {
		out, err := exec.Command(path, "flush-caches").CombinedOutput()
		if err == nil {
			return "resolvectl flush-caches succeeded: " + strings.TrimSpace(string(out)), nil
		}
	}
	return "linux test mode: dns cache flush simulated", nil
}

func (u *unixPlatformOps) ResetProxy() (string, error) {
	return "linux test mode: proxy settings reset simulated", nil
}

func (u *unixPlatformOps) RemapShare(drive, uncPath string) (string, error) {
	return fmt.Sprintf("linux test mode: share remap simulated (%s -> %s)", drive, uncPath), nil
}
