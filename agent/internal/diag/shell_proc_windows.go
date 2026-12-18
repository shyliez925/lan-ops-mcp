//go:build windows

package diag

import (
	"os/exec"
	"strconv"
	"syscall"
)

// configureProcessTree makes a shell child killable as a whole tree: the new process
// group plus CREATE_NEW_PROCESS_GROUP lets killProcessTree reach grandchildren.
func configureProcessTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
		// HideWindow keeps the shell from flashing a console window on the endpoint.
		HideWindow: true,
	}
}

// killProcessTree terminates the shell process AND every descendant. CommandContext's
// default Process.Kill only reaps the direct child; a `ping -t` or installer-spawned
// grandchild would otherwise survive the timeout and keep running unsupervised.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	// /T = tree, /F = force. Fall back to a direct kill if taskkill is unavailable.
	kill := exec.Command("taskkill", "/T", "/F", "/PID", pid)
	kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := kill.Run(); err != nil {
		_ = cmd.Process.Kill()
	}
	_, _ = cmd.Process.Wait()
}
