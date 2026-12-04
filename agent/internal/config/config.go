// Package config holds on-disk agent configuration and state.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const (
	ServiceName        = "VulnMgrAgent"
	ServiceDisplayName = "VulnMgr Agent"
	ServiceDescription = "Reports Windows patch level and installed software to the VulnMgr server (read-only)."
	ExeName            = "vmagent.exe"
)

// Config is what the operator controls (install flags / embedded config).
type Config struct {
	ServerURL        string `json:"server_url"`
	EnrollmentKey    string `json:"enrollment_key,omitempty"` // removed after successful enrollment
	CAPEM            string `json:"ca_pem,omitempty"`         // pin a private CA; empty = system roots
	ProxyURL         string `json:"proxy_url,omitempty"`
	WUTimeoutMinutes int    `json:"wu_timeout_minutes,omitempty"`
}

// State is what the agent learns at runtime.
type State struct {
	AgentID              string    `json:"agent_id"`
	AssetID              string    `json:"asset_id"`
	TenantName           string    `json:"tenant_name"`
	ServerURL            string    `json:"server_url"`
	EnrolledAt           time.Time `json:"enrolled_at"`
	LastHeartbeatAt      time.Time `json:"last_heartbeat_at"`
	LastScanAt           time.Time `json:"last_scan_at"`
	LastScanStatus       string    `json:"last_scan_status"`
	LastUploadAt         time.Time `json:"last_upload_at"`
	HeartbeatIntervalSec int       `json:"heartbeat_interval_sec"`
	ScanIntervalSec      int       `json:"scan_interval_sec"`
	WUOnlineScan         bool      `json:"wu_online_scan"`
	Revoked              bool      `json:"revoked"`
}

// Paths groups every on-disk location so a test run can use its own folder.
type Paths struct {
	DataDir string
}

func DefaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "VulnMgr")
}

func InstallDir() string {
	pf := os.Getenv("ProgramW6432") // native Program Files even from a 32-bit process
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "VulnMgr")
}

func (p Paths) Config() string   { return filepath.Join(p.DataDir, "config.json") }
func (p Paths) State() string    { return filepath.Join(p.DataDir, "state.json") }
func (p Paths) Key() string      { return filepath.Join(p.DataDir, "agent.key") }
func (p Paths) LogDir() string   { return filepath.Join(p.DataDir, "logs") }
func (p Paths) QueueDir() string { return filepath.Join(p.DataDir, "queue") }

func (p Paths) LoadConfig() (*Config, error) {
	var c Config
	if err := readJSON(p.Config(), &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (p Paths) SaveConfig(c *Config) error { return writeJSON(p.Config(), c) }

// LoadState returns an empty state (not an error) when the agent is not enrolled yet.
func (p Paths) LoadState() (*State, error) {
	var s State
	if err := readJSON(p.State(), &s); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &State{}, nil
		}
		return nil, err
	}
	return &s, nil
}

func (p Paths) SaveState(s *State) error { return writeJSON(p.State(), s) }

func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON writes atomically so a crash never leaves a half-written file.
func writeJSON(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
