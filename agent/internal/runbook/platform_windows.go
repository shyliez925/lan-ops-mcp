//go:build windows

package runbook

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	scManagerConnect     = 0x0001
	serviceStop          = 0x0020
	serviceStart         = 0x0010
	serviceQueryStatus   = 0x0004
	serviceControlStop   = 0x00000001
	serviceStateStopped  = 1
)

type winServiceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type windowsPlatformOps struct{}

func defaultPlatformOps() PlatformOps {
	return &windowsPlatformOps{}
}

// RestartService restarts a whitelisted Windows service directly via advapi32.dll SCM API (zero shell).
func (w *windowsPlatformOps) RestartService(serviceName string) (string, error) {
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	openSCM := advapi32.NewProc("OpenSCManagerW")
	openSvc := advapi32.NewProc("OpenServiceW")
	controlSvc := advapi32.NewProc("ControlService")
	startSvc := advapi32.NewProc("StartServiceW")
	queryStatus := advapi32.NewProc("QueryServiceStatus")
	closeHandle := advapi32.NewProc("CloseServiceHandle")

	scm, _, callErr := openSCM.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return "", fmt.Errorf("OpenSCManagerW failed: %v", callErr)
	}
	defer closeHandle.Call(scm)

	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return "", err
	}
	svc, _, callErr := openSvc.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(serviceStop|serviceStart|serviceQueryStatus))
	if svc == 0 {
		return "", fmt.Errorf("OpenServiceW(%s) failed: %v", serviceName, callErr)
	}
	defer closeHandle.Call(svc)

	var st winServiceStatus
	_, _, _ = controlSvc.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r, _, _ := queryStatus.Call(svc, uintptr(unsafe.Pointer(&st)))
		if r != 0 && st.CurrentState == serviceStateStopped {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}

	r, _, callErr := startSvc.Call(svc, 0, 0)
	if r == 0 {
		return "", fmt.Errorf("StartServiceW(%s) failed: %v", serviceName, callErr)
	}
	return fmt.Sprintf("Windows service %s restarted via Win32 SCM API", serviceName), nil
}

// FlushDNS invokes dnsapi.dll DnsFlushResolverCache directly (zero shell).
func (w *windowsPlatformOps) FlushDNS() (string, error) {
	dnsapi := syscall.NewLazyDLL("dnsapi.dll")
	flush := dnsapi.NewProc("DnsFlushResolverCache")
	r, _, callErr := flush.Call()
	if r == 0 {
		return "", fmt.Errorf("DnsFlushResolverCache failed: %v", callErr)
	}
	return "Windows DNS resolver cache flushed via dnsapi.dll", nil
}

// ResetProxy invokes fixed system binary netsh.exe with hardcoded arguments (no shell, no user input).
func (w *windowsPlatformOps) ResetProxy() (string, error) {
	out, err := exec.Command("netsh.exe", "winhttp", "reset", "proxy").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("netsh winhttp reset proxy failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// RemapShare invokes fixed net.exe with strictly whitelisted drive and UNC path (no shell).
func (w *windowsPlatformOps) RemapShare(drive, uncPath string) (string, error) {
	_, _ = exec.Command("net.exe", "use", drive, "/delete", "/y").CombinedOutput()
	out, err := exec.Command("net.exe", "use", drive, uncPath, "/persistent:yes").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("net use remap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("remapped %s -> %s (%s)", drive, uncPath, strings.TrimSpace(string(out))), nil
}
