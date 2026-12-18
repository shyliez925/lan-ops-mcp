package diag

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// NetworkReachabilityParams defines input for check_network_reachability.
type NetworkReachabilityParams struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	TimeoutMS int    `json:"timeout_ms"`
}

// NetworkReachabilityResult defines output for check_network_reachability.
type NetworkReachabilityResult struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reachable bool   `json:"reachable"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// CheckNetworkReachability checks TCP connectivity using pure Go net.DialTimeout (zero shell).
func (i *Inspector) CheckNetworkReachability(p NetworkReachabilityParams) (*NetworkReachabilityResult, error) {
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return nil, errors.New("host is required")
	}
	if p.Port <= 0 || p.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}
	timeoutMS := p.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 3000
	}
	if timeoutMS > 15000 {
		timeoutMS = 15000
	}

	addr := net.JoinHostPort(host, strconv.Itoa(p.Port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, time.Duration(timeoutMS)*time.Millisecond)
	elapsed := time.Since(start).Milliseconds()

	if err != nil {
		return &NetworkReachabilityResult{
			Host:      host,
			Port:      p.Port,
			Reachable: false,
			LatencyMS: elapsed,
			Error:     err.Error(),
		}, nil
	}
	_ = conn.Close()
	return &NetworkReachabilityResult{
		Host:      host,
		Port:      p.Port,
		Reachable: true,
		LatencyMS: elapsed,
	}, nil
}
