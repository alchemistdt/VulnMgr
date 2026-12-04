// Package collect gathers the read-only host inventory the agent reports.
// The JSON shape here is the wire contract (schema v1) with the server.
package collect

import "time"

const SchemaVersion = 1

type Inventory struct {
	Schema           int               `json:"schema"`
	AgentVersion     string            `json:"agent_version"`
	AgentBuild       string            `json:"agent_build"`
	CollectedAt      time.Time         `json:"collected_at"`
	DurationMs       int64             `json:"duration_ms"`
	Host             HostInfo          `json:"host"`
	OS               OSInfo            `json:"os"`
	Reboot           RebootInfo        `json:"reboot"`
	WindowsUpdate    WUInfo            `json:"windows_update"`
	InstalledUpdates []InstalledUpdate `json:"installed_updates"`
	Software         []Software        `json:"software"`
	Errors           []CollectorError  `json:"errors"`
}

type HostInfo struct {
	Hostname     string     `json:"hostname"`
	Domain       string     `json:"domain"`
	FQDN         string     `json:"fqdn"`
	PartOfDomain bool       `json:"part_of_domain"`
	DomainRole   int        `json:"domain_role"`
	Manufacturer string     `json:"manufacturer"`
	Model        string     `json:"model"`
	Serial       string     `json:"serial"`
	SMBIOSUUID   string     `json:"smbios_uuid"`
	MachineGUID  string     `json:"machine_guid"`
	LastBootAt   *time.Time `json:"last_boot_at,omitempty"`
	UptimeSec    int64      `json:"uptime_sec"`
	Interfaces   []NetIf    `json:"interfaces"`
}

type NetIf struct {
	Name string   `json:"name"`
	MAC  string   `json:"mac"`
	IPs  []string `json:"ips"`
}

type OSInfo struct {
	ProductName      string     `json:"product_name"`      // registry; says "Windows 10" even on Win11
	Caption          string     `json:"caption"`           // WMI Win32_OperatingSystem.Caption (correct on Win11)
	EditionID        string     `json:"edition_id"`        // Professional, Enterprise, EnterpriseS (LTSC), ServerStandard...
	DisplayVersion   string     `json:"display_version"`   // 22H2, 24H2 (Win10 20H2+)
	ReleaseID        string     `json:"release_id"`        // 1809, 2009 (older Win10)
	CurrentVersion   string     `json:"current_version"`   // 6.1 = Win7/2008R2, 6.3 = 8.1/2012R2 (and later, frozen)
	CurrentBuild     string     `json:"current_build"`     // "19045"
	BuildNumber      int        `json:"build_number"`      // 19045
	UBR              int        `json:"ubr"`               // update build revision, Win10+ only
	CSDVersion       string     `json:"csd_version"`       // "Service Pack 1" on Win7/2008R2
	InstallationType string     `json:"installation_type"` // Client, Server, Server Core
	Arch             string     `json:"arch"`              // x64, x86, arm64
	InstallDate      *time.Time `json:"install_date,omitempty"`
	// File version of ntoskrnl.exe, e.g. 6.3.9600.23470. On Windows 8.1 / 2012 R2 and older
	// (no UBR) this is what Microsoft's security data lists as the fixed build.
	KernelVersion string `json:"kernel_version"`
}

type RebootInfo struct {
	Pending bool     `json:"pending"`
	Reasons []string `json:"reasons"` // cbs, windows_update, file_rename
}

type WUInfo struct {
	ServiceStartType     string   `json:"service_start_type"` // auto, manual, disabled, unknown
	WSUSServer           string   `json:"wsus_server"`
	UseWUServer          bool     `json:"use_wu_server"`
	TargetGroup          string   `json:"target_group"`
	NoAutoUpdate         bool     `json:"no_auto_update"`
	AUOptions            int      `json:"au_options"`
	DoNotConnectToWUInet bool     `json:"do_not_connect_to_wu_internet"`
	DeferQualityDays     int      `json:"defer_quality_days"`
	DeferFeatureDays     int      `json:"defer_feature_days"`
	Scans                []WUScan `json:"scans"`
}

type WUScan struct {
	Source     string          `json:"source"` // default, microsoft_update
	Status     string          `json:"status"` // ok, error, timeout, skipped
	Error      string          `json:"error,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	DurationMs int64           `json:"duration_ms"`
	ResultCode int             `json:"result_code"`
	Updates    []MissingUpdate `json:"updates"`
}

type Category struct {
	ID   string `json:"id"`   // GUID, language independent
	Name string `json:"name"` // localized
	Type string `json:"type"` // UpdateClassification, Product, Company, ProductFamily
}

type MissingUpdate struct {
	UpdateID       string     `json:"update_id"`
	Revision       int        `json:"revision"`
	Title          string     `json:"title"`
	KBs            []string   `json:"kbs"`
	CVEs           []string   `json:"cves"`
	MsrcSeverity   string     `json:"msrc_severity"`
	Categories     []Category `json:"categories"`
	Type           int        `json:"type"` // 1 software, 2 driver
	BrowseOnly     bool       `json:"browse_only"`
	IsHidden       bool       `json:"is_hidden"` // hidden by an admin on the host: still missing
	IsMandatory    bool       `json:"is_mandatory"`
	IsDownloaded   bool       `json:"is_downloaded"`
	RebootRequired bool       `json:"reboot_required"`
	ReleasedAt     *time.Time `json:"released_at,omitempty"`
	SupportURL     string     `json:"support_url"`
}

type InstalledUpdate struct {
	KB          string     `json:"kb"`
	Title       string     `json:"title"`
	InstalledAt *time.Time `json:"installed_at,omitempty"`
	Source      string     `json:"source"` // wu_history, qfe
	Result      string     `json:"result"` // succeeded, failed, ... (wu_history only)
	UpdateID    string     `json:"update_id,omitempty"`
	Description string     `json:"description,omitempty"` // qfe Description (Security Update, Update...)
}

type Software struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Publisher       string            `json:"publisher"`
	InstallDate     string            `json:"install_date,omitempty"` // as found, usually YYYYMMDD
	InstallLocation string            `json:"install_location,omitempty"`
	Scope           string            `json:"scope"` // machine, user
	UserSID         string            `json:"user_sid,omitempty"`
	UserName        string            `json:"user_name,omitempty"`
	Arch            string            `json:"arch,omitempty"` // x64, x86, neutral, arm64
	Source          string            `json:"source"`         // registry, appx, office_c2r
	ProductCode     string            `json:"product_code,omitempty"`
	Extra           map[string]string `json:"extra,omitempty"`
}

type CollectorError struct {
	Collector string `json:"collector"`
	Error     string `json:"error"`
}
