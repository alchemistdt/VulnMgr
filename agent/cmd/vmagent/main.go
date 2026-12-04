// vmagent is the VulnMgr endpoint agent: a read-only Windows service that reports
// patch level and installed software to the VulnMgr server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"vulnmgr/agent/internal/agent"
	"vulnmgr/agent/internal/collect"
	"vulnmgr/agent/internal/config"
	"vulnmgr/agent/internal/logging"
	"vulnmgr/agent/internal/service"
	"vulnmgr/agent/internal/version"
	"vulnmgr/agent/internal/winutil"
)

const usage = `VulnMgr agent %s (%s build)

Usage: vmagent <command> [flags]

Commands:
  install     Install as a Windows service, enroll, and start (run as Administrator)
                --server URL    server address (defaults to the one embedded in this exe)
                --key KEY       company enrollment key (defaults to the embedded one)
                --ca-file PATH  PEM file of a private CA to pin
                --proxy URL     HTTP proxy
  uninstall   Stop and remove the service and its data (--keep-data to keep it)
  status      Show service, enrollment and last scan state
  scan        Collect the inventory once and print it as JSON (nothing is sent)
                --no-wu         skip the Windows Update search (fast)
                --out FILE      write to FILE instead of stdout
  run         Run in the foreground for troubleshooting
                --once          enroll, heartbeat, scan and upload once, then exit
                --data-dir DIR  use DIR instead of %%ProgramData%%\VulnMgr
                --server, --key, --ca-file, --proxy as for install
  version     Print the version
`

func main() {
	if service.IsWindowsService() {
		runService()
		return
	}
	if len(os.Args) < 2 {
		fmt.Printf(usage, version.Version, version.Build())
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		err = cmdInstall(os.Args[2:])
	case "uninstall":
		err = cmdUninstall(os.Args[2:])
	case "status":
		err = cmdStatus()
	case "scan":
		err = cmdScan(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("vmagent %s (%s build)\n", version.Version, version.Build())
	case "help", "--help", "-h", "/?":
		fmt.Printf(usage, version.Version, version.Build())
	default:
		fmt.Printf(usage, version.Version, version.Build())
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// --- service mode ---------------------------------------------------------

func runService() {
	paths := config.Paths{DataDir: config.DefaultDataDir()}
	log := logging.New(paths.LogDir(), false)
	defer log.Close()
	winutil.LowerPriority()
	err := service.Run(func(ctx context.Context) {
		cfg, err := paths.LoadConfig()
		if err != nil {
			log.Printf("cannot load config %s: %v", paths.Config(), err)
			return
		}
		a, err := agent.New(paths, cfg, log)
		if err != nil {
			log.Printf("cannot start agent: %v", err)
			return
		}
		a.Run(ctx)
	})
	if err != nil {
		log.Printf("service error: %v", err)
	}
}

// --- shared flag handling --------------------------------------------------

type connFlags struct {
	server, key, caFile, proxy string
}

func (c *connFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.server, "server", "", "server URL")
	fs.StringVar(&c.key, "key", "", "enrollment key")
	fs.StringVar(&c.caFile, "ca-file", "", "PEM file of a CA to pin")
	fs.StringVar(&c.proxy, "proxy", "", "HTTP proxy URL")
}

// resolve merges flags over an existing config over the embedded config.
func (c *connFlags) resolve(existing *config.Config) (*config.Config, error) {
	cfg := &config.Config{}
	if existing != nil {
		*cfg = *existing
	}
	if e, ok := config.ReadEmbedded(); ok {
		if cfg.ServerURL == "" {
			cfg.ServerURL = e.ServerURL
		}
		if cfg.CAPEM == "" {
			cfg.CAPEM = e.CAPEM
		}
		if cfg.EnrollmentKey == "" && c.key == "" {
			cfg.EnrollmentKey = e.EnrollmentKey
		}
	}
	if c.server != "" {
		cfg.ServerURL = c.server
	}
	if c.key != "" {
		cfg.EnrollmentKey = strings.TrimSpace(c.key)
	}
	if c.proxy != "" {
		cfg.ProxyURL = c.proxy
	}
	if c.caFile != "" {
		b, err := os.ReadFile(c.caFile)
		if err != nil {
			return nil, fmt.Errorf("read --ca-file: %v", err)
		}
		cfg.CAPEM = string(b)
	}
	if cfg.ServerURL == "" {
		return nil, errors.New("no server URL: pass --server or use an exe downloaded from the panel")
	}
	return cfg, nil
}

// --- install / uninstall ---------------------------------------------------

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	var cf connFlags
	cf.register(fs)
	fs.Parse(args)

	if !winutil.IsElevated() {
		return errors.New("install must run as Administrator (right-click > Run as administrator, or an elevated prompt)")
	}
	paths := config.Paths{DataDir: config.DefaultDataDir()}
	existing, _ := paths.LoadConfig()
	cfg, err := cf.resolve(existing)
	if err != nil {
		return err
	}

	fmt.Println("Stopping existing service (if any)...")
	if err := service.Stop(); err != nil {
		return err
	}

	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		return err
	}
	if err := winutil.RestrictDir(paths.DataDir); err != nil {
		return fmt.Errorf("secure %s: %v", paths.DataDir, err)
	}
	target, err := installBinary()
	if err != nil {
		return err
	}
	if err := paths.SaveConfig(cfg); err != nil {
		return err
	}

	log := logging.New(paths.LogDir(), true)
	defer log.Close()
	a, err := agent.New(paths, cfg, log)
	if err != nil {
		return err
	}
	if !a.Enrolled() {
		fmt.Println("Enrolling with", cfg.ServerURL, "...")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := a.Enroll(ctx); err != nil {
			return fmt.Errorf("enrollment failed: %v", err)
		}
	} else {
		fmt.Println("Already enrolled as", a.State().AgentID, "- keeping the existing identity.")
	}

	fmt.Println("Registering and starting the service...")
	if err := service.Install(target); err != nil {
		return err
	}
	fmt.Printf("\nInstalled. Agent %s reports to %q (%s).\nService %q is %s. Logs: %s\n",
		a.State().AgentID, a.State().TenantName, cfg.ServerURL, config.ServiceName, service.Status(), paths.LogDir())
	if a.State().LastScanAt.IsZero() {
		fmt.Println("The first scan is running now; results appear in the panel in a few minutes" +
			" (the Windows Update check takes longest, especially on older Windows).")
	}
	return nil
}

// installBinary copies this exe to Program Files\VulnMgr\vmagent.exe.
func installBinary() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := config.InstallDir()
	target := filepath.Join(dir, config.ExeName)
	if strings.EqualFold(filepath.Clean(self), filepath.Clean(target)) {
		return target, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	src, err := os.Open(self)
	if err != nil {
		return "", err
	}
	defer src.Close()
	tmp := target + ".new"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", fmt.Errorf("replace %s: %v", target, err)
	}
	return target, nil
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	keep := fs.Bool("keep-data", false, "keep configuration, identity and logs")
	fs.Parse(args)
	if !winutil.IsElevated() {
		return errors.New("uninstall must run as Administrator")
	}
	paths := config.Paths{DataDir: config.DefaultDataDir()}

	if cfg, err := paths.LoadConfig(); err == nil {
		if a, err := agent.New(paths, cfg, logging.New("", false)); err == nil && a.Enrolled() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := a.Unenroll(ctx); err != nil {
				fmt.Println("Note: could not notify the server:", err)
			}
			cancel()
		}
	}
	fmt.Println("Stopping service...")
	if err := service.Stop(); err != nil {
		return err
	}
	if err := service.Remove(); err != nil {
		return fmt.Errorf("remove service: %v", err)
	}
	dir := config.InstallDir()
	exe := filepath.Join(dir, config.ExeName)
	if err := os.Remove(exe); err != nil && !os.IsNotExist(err) {
		_ = winutil.DeleteOnReboot(exe) // we are probably running from it
		_ = winutil.DeleteOnReboot(dir)
		fmt.Println("The program folder will be removed at next reboot:", dir)
	} else {
		os.Remove(dir)
	}
	if !*keep {
		if err := os.RemoveAll(paths.DataDir); err != nil {
			fmt.Println("Could not remove", paths.DataDir, ":", err)
		}
	}
	fmt.Println("Uninstalled.")
	return nil
}

// --- status / scan / run -----------------------------------------------------

func cmdStatus() error {
	paths := config.Paths{DataDir: config.DefaultDataDir()}
	fmt.Printf("vmagent %s (%s build)\n", version.Version, version.Build())
	fmt.Println("Service:  ", service.Status())
	if e, ok := config.ReadEmbedded(); ok {
		fmt.Printf("Embedded: server=%s company=%q\n", e.ServerURL, e.TenantName)
	}
	cfg, err := paths.LoadConfig()
	if err != nil {
		fmt.Println("Config:   not installed (or run as Administrator to read it)")
		return nil
	}
	st, _ := paths.LoadState()
	fmt.Println("Server:   ", cfg.ServerURL)
	if st == nil || st.AgentID == "" {
		fmt.Println("Enrolled:  no")
		return nil
	}
	fmt.Printf("Enrolled:  yes, agent %s, company %q since %s\n", st.AgentID, st.TenantName, st.EnrolledAt.Format(time.RFC3339))
	fmt.Println("Heartbeat:", fmtTime(st.LastHeartbeatAt))
	fmt.Println("Last scan:", fmtTime(st.LastScanAt), st.LastScanStatus)
	fmt.Println("Upload:   ", fmtTime(st.LastUploadAt))
	if st.Revoked {
		fmt.Println("REVOKED:   this agent was revoked in the panel")
	}
	return nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	noWU := fs.Bool("no-wu", false, "skip the Windows Update search")
	out := fs.String("out", "", "write JSON to this file")
	online := fs.Bool("online", true, "on WSUS hosts also search Microsoft Update")
	fs.Parse(args)

	inv := collect.Collect(collect.Options{
		AgentVersion: version.Version, AgentBuild: version.Build(),
		WUOnlineScan: *online, WUTimeout: 30 * time.Minute, SkipWU: *noWU,
	})
	b, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	if *out != "" {
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s (status %s, %d software, %d installed updates, %d errors)\n",
			*out, agent.ScanStatus(inv), len(inv.Software), len(inv.InstalledUpdates), len(inv.Errors))
		return nil
	}
	_, err = os.Stdout.Write(append(b, '\n'))
	return err
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var cf connFlags
	cf.register(fs)
	once := fs.Bool("once", false, "run one cycle and exit")
	dataDir := fs.String("data-dir", "", "data directory (default %ProgramData%\\VulnMgr)")
	fs.Parse(args)

	paths := config.Paths{DataDir: config.DefaultDataDir()}
	if *dataDir != "" {
		abs, err := filepath.Abs(*dataDir)
		if err != nil {
			return err
		}
		paths.DataDir = abs
	}
	existing, _ := paths.LoadConfig()
	cfg, err := cf.resolve(existing)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		return err
	}
	if err := paths.SaveConfig(cfg); err != nil {
		return fmt.Errorf("save config (run as Administrator, or use --data-dir): %v", err)
	}
	log := logging.New(paths.LogDir(), true)
	defer log.Close()
	a, err := agent.New(paths, cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *once {
		return a.RunOnce(ctx)
	}
	a.Run(ctx)
	return nil
}
