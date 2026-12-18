//go:build !windows

package diag

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// InspectProcessesServices reads /proc on Linux/Unix without invoking any shell.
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
		entries, err := os.ReadDir("/proc")
		if err == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				pid, err := strconv.Atoi(ent.Name())
				if err != nil {
					continue
				}
				name, status := readProcStatus(filepath.Join("/proc", ent.Name()))
				if name == "" {
					continue
				}
				if filter != "" && !strings.Contains(strings.ToLower(name), filter) {
					continue
				}
				res.Processes = append(res.Processes, ProcessItem{
					PID:    pid,
					Name:   name,
					Status: status,
				})
				if len(res.Processes) >= 200 {
					break
				}
			}
		}
	}

	if (mode == "all" || mode == "service") && i.cfg != nil {
		for _, svc := range i.cfg.AllowedServices {
			if filter != "" && !strings.Contains(strings.ToLower(svc), filter) {
				continue
			}
			res.Services = append(res.Services, ServiceItem{
				Name:   svc,
				Status: "linux_stub_check_unavailable_without_systemd",
			})
		}
	}

	return res, nil
}

func readProcStatus(procDir string) (name string, status string) {
	if comm, err := os.ReadFile(filepath.Join(procDir, "comm")); err == nil {
		name = strings.TrimSpace(string(comm))
	}
	f, err := os.Open(filepath.Join(procDir, "status"))
	if err != nil {
		return name, ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if name == "" && strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		}
		if strings.HasPrefix(line, "State:") {
			status = strings.TrimSpace(strings.TrimPrefix(line, "State:"))
			if name != "" {
				break
			}
		}
	}
	return name, status
}
