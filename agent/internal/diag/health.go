package diag

import (
	"net"
	"os"
	"runtime"
	"time"
)

// MemoryInfo represents host memory statistics in megabytes.
type MemoryInfo struct {
	TotalMB uint64 `json:"total_mb"`
	FreeMB  uint64 `json:"free_mb"`
	UsedMB  uint64 `json:"used_mb"`
}

// DiskInfo represents disk statistics in gigabytes.
type DiskInfo struct {
	Path    string  `json:"path"`
	TotalGB float64 `json:"total_gb"`
	FreeGB  float64 `json:"free_gb"`
	UsedGB  float64 `json:"used_gb"`
}

// HostHealthResult is returned by get_host_health.
type HostHealthResult struct {
	HostID      string     `json:"host_id"`
	Hostname    string     `json:"hostname"`
	OS          string     `json:"os"`
	Arch        string     `json:"arch"`
	CPUCores    int        `json:"cpu_cores"`
	Memory      MemoryInfo `json:"memory"`
	Disk        DiskInfo   `json:"disk"`
	Disks       []DiskInfo `json:"disks,omitempty"`
	IntranetIPs []string   `json:"intranet_ips"`
	CollectedAt string     `json:"collected_at"`
}

// GetHostHealth collects read-only host health information.
func (i *Inspector) GetHostHealth() (*HostHealthResult, error) {
	hostname, _ := os.Hostname()
	hostID := hostname
	if i.cfg != nil && i.cfg.HostID != "" {
		hostID = i.cfg.HostID
	}

	mem := readMemoryInfo()
	disks := readDisksInfo()
	var primaryDisk DiskInfo
	if len(disks) > 0 {
		primaryDisk = disks[0]
	} else {
		primaryDisk = readDiskInfo()
	}
	ips := listIntranetIPs()

	return &HostHealthResult{
		HostID:      hostID,
		Hostname:    hostname,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
		Memory:      mem,
		Disk:        primaryDisk,
		Disks:       disks,
		IntranetIPs: ips,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func listIntranetIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			ips = append(ips, v4.String())
		}
	}
	if ips == nil {
		return []string{}
	}
	return ips
}
