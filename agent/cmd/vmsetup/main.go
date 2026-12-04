// vmagent-setup is the universal VulnMgr installer: one exe for every supported Windows.
//
// It is built with Go 1.20 for 32-bit x86, so it starts on Windows 7 SP1 through Windows 11 /
// Server 2025, 32- or 64-bit. It carries the three agent builds (gzip) and installs the one that
// matches the host:
//
//	Windows 10/11, Server 2016+ (build 10240+), 64-bit  -> modern agent (current Go)
//	Windows 7 SP1 / 8.1, Server 2008 R2 / 2012 / 2012 R2, 64-bit -> legacy agent (Go 1.20)
//	any 32-bit Windows                                    -> legacy 32-bit agent
//
// The company config the server stamped into this installer is copied into the agent it installs.
package main

import (
	"bytes"
	"compress/gzip"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"vulnmgr/agent/internal/config"
	"vulnmgr/agent/internal/version"
	"vulnmgr/agent/internal/winutil"
)

//go:embed payload
var payloads embed.FS

const usage = `VulnMgr setup %s

Usage: vmagent-setup.exe [install] [options]    install or upgrade the agent (default)
       vmagent-setup.exe uninstall               remove the agent
       vmagent-setup.exe detect                  show what would be installed on this host

Options (only needed for an installer that was not downloaded from the panel):
  --server URL  --key KEY  --ca-file PEM  --proxy URL
  --extract DIR   write the agent this host needs to DIR instead of installing it
  --quiet         never wait for Enter at the end
`

var procGetNativeSystemInfo = syscall.NewLazyDLL("kernel32.dll").NewProc("GetNativeSystemInfo")

func main() {
	os.Exit(run())
}

func run() int {
	// Double-clicked (started by Explorer): ask for admin via UAC and keep the window open at the end.
	// Anything else (PowerShell, GPO, Intune, SCCM/RMM as SYSTEM) never prompts and never waits.
	interactive := startedByExplorer()
	args := os.Args[1:]
	cmd := "install"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[0], "/") {
		cmd, args = strings.ToLower(args[0]), args[1:]
	}
	fs := flag.NewFlagSet("vmagent-setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "")
	key := fs.String("key", "", "")
	caFile := fs.String("ca-file", "", "")
	proxy := fs.String("proxy", "", "")
	extract := fs.String("extract", "", "")
	quiet := fs.Bool("quiet", false, "")
	forcePause := fs.Bool("pause", false, "") // set on the elevated relaunch of a double-click
	if err := fs.Parse(normalizeArgs(args)); err != nil {
		fmt.Printf(usage, version.Version)
		return 2
	}
	interactive = interactive || *forcePause
	pause := interactive && !*quiet
	code := 0
	defer func() {
		if pause {
			fmt.Print("\nPress Enter to close...")
			fmt.Scanln()
		}
	}()

	host, err := detect()
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}

	switch cmd {
	case "detect":
		printHost(host)
	case "install":
		printHost(host)
		if *extract == "" && !winutil.IsElevated() {
			if interactive {
				if err := relaunchElevated(); err != nil {
					fmt.Println("error: administrator rights are needed:", err)
					return 1
				}
				pause = false // the elevated window takes over
				return 0
			}
			fmt.Println("error: run this as Administrator (elevated prompt, or SYSTEM via GPO / Intune / SCCM).")
			return 1
		}
		code = install(host, *extract, passthrough(*server, *key, *caFile, *proxy))
	case "uninstall":
		code = uninstall(interactive)
		if code < 0 {
			pause = false
			return 0
		}
	case "version", "--version", "-v":
		fmt.Printf("vmagent-setup %s\n", version.Version)
	default:
		fmt.Printf(usage, version.Version)
		return 2
	}
	return code
}

// normalizeArgs accepts /quiet and /extract style switches as well.
func normalizeArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if strings.HasPrefix(a, "/") && len(a) > 1 {
			a = "--" + a[1:]
		}
		out = append(out, a)
	}
	return out
}

// --- host detection ----------------------------------------------------------------------

type hostInfo struct {
	name     string
	build    uint32
	server   bool
	arch     string
	agent    string // payload file
	agentTag string
}

func detect() (hostInfo, error) {
	v := windows.RtlGetVersion() // real version: unaffected by the compatibility manifest
	h := hostInfo{build: v.BuildNumber, server: v.ProductType != 1, arch: nativeArch()}

	h.name = "Windows"
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		if s, _, err := k.GetStringValue("ProductName"); err == nil {
			h.name = s
		}
		if s, _, err := k.GetStringValue("DisplayVersion"); err == nil && s != "" {
			h.name += " " + s
		}
		k.Close()
	}
	if !h.server && h.build >= 22000 && strings.HasPrefix(h.name, "Windows 10") {
		h.name = "Windows 11" + strings.TrimPrefix(h.name, "Windows 10") // ProductName still says 10 on 11
	}

	switch {
	case h.build < 7601:
		return h, fmt.Errorf("%s (build %d) is not supported: Windows 7 SP1 / Server 2008 R2 SP1 or newer is required", h.name, h.build)
	case h.arch == "x86":
		h.agent, h.agentTag = "vmagent-legacy-windows-386.exe.gz", "legacy 32-bit"
	case h.build >= 10240 && (h.arch == "x64" || h.arch == "arm64"):
		h.agent, h.agentTag = "vmagent-windows-amd64.exe.gz", "modern 64-bit"
	case h.arch == "x64":
		h.agent, h.agentTag = "vmagent-legacy-windows-amd64.exe.gz", "legacy 64-bit"
	default:
		return h, fmt.Errorf("unsupported processor architecture %q", h.arch)
	}
	return h, nil
}

func printHost(h hostInfo) {
	fmt.Printf("VulnMgr setup %s\n", version.Version)
	fmt.Printf("This host: %s (build %d, %s) -> %s agent\n", h.name, h.build, h.arch, h.agentTag)
	if e, ok := config.ReadEmbedded(); ok {
		fmt.Printf("Company:   %s (%s)\n", e.TenantName, e.ServerURL)
	}
}

type systemInfo struct {
	ProcessorArchitecture uint16
	_                     uint16
	_                     uint32
	_                     uintptr
	_                     uintptr
	_                     uintptr
	_                     uint32
	_                     uint32
	_                     uint32
	_                     uint16
	_                     uint16
}

func nativeArch() string {
	var si systemInfo
	if procGetNativeSystemInfo.Find() != nil {
		return "x86"
	}
	procGetNativeSystemInfo.Call(uintptr(unsafe.Pointer(&si)))
	switch si.ProcessorArchitecture {
	case 9:
		return "x64"
	case 12:
		return "arm64"
	case 0:
		return "x86"
	}
	return fmt.Sprintf("unknown(%d)", si.ProcessorArchitecture)
}

// --- install / uninstall ----------------------------------------------------------------------

func passthrough(server, key, caFile, proxy string) []string {
	var a []string
	for _, kv := range [][2]string{{"--server", server}, {"--key", key}, {"--ca-file", caFile}, {"--proxy", proxy}} {
		if kv[1] != "" {
			a = append(a, kv[0], kv[1])
		}
	}
	return a
}

func agentImage(h hostInfo) ([]byte, error) {
	gz, err := payloads.ReadFile("payload/" + h.agent)
	if err != nil {
		return nil, fmt.Errorf("this installer was built without the %s agent", h.agentTag)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	image, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	// Hand the company config to the agent, so the installed agent is the same as a panel-stamped one.
	if cfg := config.EmbeddedRaw(); cfg != nil {
		return config.StampBytes(image, cfg)
	}
	return image, nil
}

func install(h hostInfo, extractDir string, extra []string) int {
	image, err := agentImage(h)
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	if extractDir != "" {
		if err := os.MkdirAll(extractDir, 0o755); err != nil {
			fmt.Println("error:", err)
			return 1
		}
		out := filepath.Join(extractDir, "vmagent.exe")
		if err := os.WriteFile(out, image, 0o755); err != nil {
			fmt.Println("error:", err)
			return 1
		}
		fmt.Println("Extracted", out, "(not installed)")
		return 0
	}

	tmp, err := os.MkdirTemp("", "vulnmgr-setup-")
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	defer os.RemoveAll(tmp)
	exe := filepath.Join(tmp, "vmagent.exe")
	if err := os.WriteFile(exe, image, 0o755); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	cmd := exec.Command(exe, append([]string{"install"}, extra...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Println("error:", err)
		return 1
	}
	return 0
}

// uninstall runs the installed agent's own uninstall. Returns -1 when it handed over to an elevated window.
func uninstall(interactive bool) int {
	exe := filepath.Join(config.InstallDir(), config.ExeName)
	if _, err := os.Stat(exe); err != nil {
		fmt.Println("The agent is not installed on this host.")
		return 0
	}
	if !winutil.IsElevated() {
		if interactive {
			if err := relaunchElevated(); err != nil {
				fmt.Println("error: administrator rights are needed:", err)
				return 1
			}
			return -1
		}
		fmt.Println("error: run this as Administrator.")
		return 1
	}
	cmd := exec.Command(exe, "uninstall")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Println("error:", err)
		return 1
	}
	return 0
}

// --- console & elevation -----------------------------------------------------------------------

// startedByExplorer reports a double-click. (Owning the console is not a usable signal: a
// console program started by SCCM or an RMM as SYSTEM also gets a console of its own.)
func startedByExplorer() bool {
	ppid := uint32(os.Getppid())
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ProcessID == ppid {
			return strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), "explorer.exe")
		}
	}
	return false
}

// relaunchElevated starts this exe again through the UAC prompt with the same arguments.
func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	quoted := []string{"--pause"}
	for _, a := range os.Args[1:] {
		quoted = append(quoted, syscall.EscapeArg(a))
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err := windows.ShellExecute(0, verb, file, params, cwd, windows.SW_NORMAL); err != nil {
		return err
	}
	fmt.Println("Continuing in the administrator window...")
	return nil
}
