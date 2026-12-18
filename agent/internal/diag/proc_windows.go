//go:build windows

package diag

import (
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	th32csSnapProcess    = 0x00000002
	scManagerConnect     = 0x0001
	serviceQueryStatus   = 0x0004
	serviceStopped       = 1
	serviceStartPending  = 2
	serviceStopPending   = 3
	serviceRunning       = 4
	serviceContinuePend  = 5
	servicePausePending  = 6
	servicePaused        = 7
)

type processEntry32W struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// InspectProcessesServices enumerates processes via Toolhelp32 and queries services via Win32 SCM API (zero shell).
func (i *Inspector) InspectProcessesServices(p InspectProcessesParams) (*InspectProcessesResult, error) {
	filter := strings.ToLower(strings.TrimSpace(p.Name))
	mode := strings.ToLower(strings.TrimSpace(p.Type))
	if mode == "" {
		mode = "all"
	}

	res := &InspectProcessesResult{
		Platform:  runtime.GOOS,
		Filter:    p.Name,
		Processes: []ProcessItem{},
		Services:  []ServiceItem{},
	}

	if mode == "all" || mode == "process" {
		res.Processes = listWindowsProcesses(filter)
	}
	if mode == "all" || mode == "service" {
		var candidates []string
		if i.cfg != nil {
			candidates = append(candidates, i.cfg.AllowedServices...)
		}
		if p.Name != "" {
			found := false
			for _, c := range candidates {
				if strings.EqualFold(c, p.Name) {
					found = true
					break
				}
			}
			if !found {
				candidates = append(candidates, p.Name)
			}
		}
		res.Services = queryWindowsServices(candidates, filter)
	}
	return res, nil
}

func listWindowsProcesses(filter string) []ProcessItem {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	createSnap := kernel32.NewProc("CreateToolhelp32Snapshot")
	procFirst := kernel32.NewProc("Process32FirstW")
	procNext := kernel32.NewProc("Process32NextW")

	snap, _, _ := createSnap.Call(uintptr(th32csSnapProcess), 0)
	if snap == 0 || syscall.Handle(snap) == syscall.InvalidHandle {
		return []ProcessItem{}
	}
	defer syscall.CloseHandle(syscall.Handle(snap))

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))

	ret, _, _ := procFirst.Call(snap, uintptr(unsafe.Pointer(&entry)))
	if ret == 0 {
		return []ProcessItem{}
	}

	items := []ProcessItem{}
	for {
		name := syscall.UTF16ToString(entry.ExeFile[:])
		if filter == "" || strings.Contains(strings.ToLower(name), filter) {
			items = append(items, ProcessItem{
				PID:    int(entry.ProcessID),
				Name:   name,
				Status: "running",
			})
			if len(items) >= 200 {
				break
			}
		}
		ret, _, _ = procNext.Call(snap, uintptr(unsafe.Pointer(&entry)))
		if ret == 0 {
			break
		}
	}
	return items
}

func queryWindowsServices(names []string, filter string) []ServiceItem {
	advapi32 := syscall.NewLazyDLL("advapi32.dll")
	openSCM := advapi32.NewProc("OpenSCManagerW")
	openSvc := advapi32.NewProc("OpenServiceW")
	queryStatus := advapi32.NewProc("QueryServiceStatus")
	closeHandle := advapi32.NewProc("CloseServiceHandle")

	scm, _, _ := openSCM.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return []ServiceItem{}
	}
	defer closeHandle.Call(scm)

	items := []ServiceItem{}
	for _, name := range names {
		if filter != "" && !strings.Contains(strings.ToLower(name), filter) {
			continue
		}
		namePtr, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		svc, _, _ := openSvc.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(serviceQueryStatus))
		if svc == 0 {
			items = append(items, ServiceItem{Name: name, Status: "not_found_or_denied"})
			continue
		}
		var st serviceStatus
		r, _, _ := queryStatus.Call(svc, uintptr(unsafe.Pointer(&st)))
		closeHandle.Call(svc)
		if r == 0 {
			items = append(items, ServiceItem{Name: name, Status: "unknown"})
			continue
		}
		items = append(items, ServiceItem{Name: name, Status: serviceStateString(st.CurrentState)})
	}
	return items
}

func serviceStateString(state uint32) string {
	switch state {
	case serviceStopped:
		return "stopped"
	case serviceStartPending:
		return "start_pending"
	case serviceStopPending:
		return "stop_pending"
	case serviceRunning:
		return "running"
	case serviceContinuePend:
		return "continue_pending"
	case servicePausePending:
		return "pause_pending"
	case servicePaused:
		return "paused"
	default:
		return "unknown"
	}
}
