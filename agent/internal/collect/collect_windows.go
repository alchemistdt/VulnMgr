package collect

import (
	"strings"
	"sync"
	"time"
)

type Options struct {
	AgentVersion string
	AgentBuild   string
	WUOnlineScan bool          // on WSUS hosts, also ask Microsoft Update directly
	WUTimeout    time.Duration // hard cap for the Windows Update search
	SkipWU       bool          // fast local test runs
}

// Collect gathers the full read-only inventory. It never returns an error: each
// collector failure is recorded in Inventory.Errors so partial data still reaches the server.
func Collect(opts Options) *Inventory {
	start := time.Now()
	if opts.WUTimeout <= 0 {
		opts.WUTimeout = 30 * time.Minute
	}
	inv := &Inventory{
		Schema:           SchemaVersion,
		AgentVersion:     opts.AgentVersion,
		AgentBuild:       opts.AgentBuild,
		CollectedAt:      start.UTC().Truncate(time.Second),
		InstalledUpdates: []InstalledUpdate{},
		Software:         []Software{},
		Errors:           []CollectorError{},
	}

	inv.OS = collectOS()
	inv.Host = collectHost()
	inv.Reboot = collectReboot()
	inv.WindowsUpdate = collectWUConfig()

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		wmi     wmiResult
		sw      []Software
		scans   []WUScan
		history []InstalledUpdate
	)
	addErrs := func(e []CollectorError) {
		mu.Lock()
		inv.Errors = append(inv.Errors, e...)
		mu.Unlock()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		r, e := collectWMI()
		wmi = r
		addErrs(e)
	}()
	go func() {
		defer wg.Done()
		s, e := collectSoftware()
		sw = s
		addErrs(e)
	}()
	if opts.SkipWU {
		scans = []WUScan{{Source: "default", Status: "skipped", Error: "skipped by --no-wu", StartedAt: time.Now().UTC(), Updates: []MissingUpdate{}}}
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, h, e := collectWindowsUpdate(inv.WindowsUpdate, opts.WUOnlineScan, opts.WUTimeout)
			scans, history = s, h
			addErrs(e)
		}()
	}
	wg.Wait()

	inv.Host.Manufacturer = wmi.Manufacturer
	inv.Host.Model = wmi.Model
	inv.Host.Serial = wmi.Serial
	inv.Host.SMBIOSUUID = wmi.SMBIOSUUID
	inv.Host.PartOfDomain = wmi.PartOfDomain
	inv.Host.DomainRole = wmi.DomainRole
	if inv.Host.Domain == "" && wmi.Domain != "" && !strings.EqualFold(wmi.Domain, "WORKGROUP") {
		inv.Host.Domain = wmi.Domain
	}
	inv.OS.Caption = wmi.OSCaption

	if sw != nil {
		inv.Software = sw
	}
	inv.WindowsUpdate.Scans = scans
	inv.InstalledUpdates = append(inv.InstalledUpdates, history...)
	inv.InstalledUpdates = append(inv.InstalledUpdates, wmi.HotFixes...)

	inv.DurationMs = int64(time.Since(start) / time.Millisecond)
	return inv
}

// UptimeSec is the time since the host last booted.
func UptimeSec() int64 { return int64(uptime() / time.Second) }

// Identity returns the fields the server uses to recognise a reinstalled host.
func Identity() (hostname, domain, machineGUID, smbiosUUID, caption, build string) {
	h := collectHost()
	o := collectOS()
	wmi, _ := collectWMI()
	return h.Hostname, h.Domain, h.MachineGUID, wmi.SMBIOSUUID, wmi.OSCaption, o.CurrentBuild
}
