package diag

// InspectProcessesParams defines input for inspect_processes_services.
type InspectProcessesParams struct {
	Name string `json:"name,omitempty"`
	Type string `json:"type,omitempty"` // "process", "service", or "all" (default)
}

// ProcessItem represents a single running process.
type ProcessItem struct {
	PID    int    `json:"pid"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// ServiceItem represents a system service status.
type ServiceItem struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// InspectProcessesResult defines output for inspect_processes_services.
type InspectProcessesResult struct {
	Platform  string        `json:"platform"`
	Filter    string        `json:"filter"`
	Processes []ProcessItem `json:"processes"`
	Services  []ServiceItem `json:"services"`
}
