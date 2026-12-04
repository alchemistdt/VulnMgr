package collect

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

var (
	modkernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetTickCount64      = modkernel32.NewProc("GetTickCount64")
	procGetNativeSystemInfo = modkernel32.NewProc("GetNativeSystemInfo")
)

const ntCurrentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

func collectOS() OSInfo {
	o := OSInfo{}
	k, err := regOpen(registry.LOCAL_MACHINE, ntCurrentVersion, view64)
	if err == nil {
		o.ProductName = keyString(k, "ProductName")
		o.EditionID = keyString(k, "EditionID")
		o.DisplayVersion = keyString(k, "DisplayVersion")
		o.ReleaseID = keyString(k, "ReleaseId")
		o.CurrentVersion = keyString(k, "CurrentVersion")
		o.CurrentBuild = keyString(k, "CurrentBuild")
		if o.CurrentBuild == "" {
			o.CurrentBuild = keyString(k, "CurrentBuildNumber")
		}
		o.CSDVersion = keyString(k, "CSDVersion")
		o.InstallationType = keyString(k, "InstallationType")
		if ubr, ok := keyInt(k, "UBR"); ok {
			o.UBR = ubr
		}
		if ts, ok := keyInt(k, "InstallDate"); ok && ts > 0 {
			t := time.Unix(int64(uint32(ts)), 0).UTC()
			o.InstallDate = &t
		}
		k.Close()
	}
	o.BuildNumber, _ = strconv.Atoi(o.CurrentBuild)
	o.Arch = nativeArch()
	o.KernelVersion = kernelVersion()
	return o
}

var (
	modversion                  = syscall.NewLazyDLL("version.dll")
	procGetFileVersionInfoSizeW = modversion.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = modversion.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = modversion.NewProc("VerQueryValueW")
)

// kernelVersion returns the file version of ntoskrnl.exe ("6.3.9600.23470").
func kernelVersion() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	// A 32-bit process on 64-bit Windows sees SysWOW64 as System32; Sysnative is the real one.
	for _, dir := range []string{`System32`, `Sysnative`} {
		if v := fileVersion(root + `\` + dir + `\ntoskrnl.exe`); v != "" {
			return v
		}
	}
	return ""
}

type vsFixedFileInfo struct {
	Signature, StrucVersion, FileVersionMS, FileVersionLS uint32
	ProductVersionMS, ProductVersionLS                    uint32
	FileFlagsMask, FileFlags, FileOS, FileType            uint32
	FileSubtype, FileDateMS, FileDateLS                   uint32
}

func fileVersion(path string) string {
	if procGetFileVersionInfoSizeW.Find() != nil {
		return ""
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	size, _, _ := procGetFileVersionInfoSizeW.Call(uintptr(unsafe.Pointer(p)), 0)
	if size == 0 {
		return ""
	}
	buf := make([]byte, size)
	if r, _, _ := procGetFileVersionInfoW.Call(uintptr(unsafe.Pointer(p)), 0, size, uintptr(unsafe.Pointer(&buf[0]))); r == 0 {
		return ""
	}
	root, _ := syscall.UTF16PtrFromString(`\`)
	var info *vsFixedFileInfo
	var infoLen uint32
	if r, _, _ := procVerQueryValueW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(root)),
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&infoLen))); r == 0 || info == nil {
		return ""
	}
	return strconv.Itoa(int(info.FileVersionMS>>16)) + "." + strconv.Itoa(int(info.FileVersionMS&0xffff)) + "." +
		strconv.Itoa(int(info.FileVersionLS>>16)) + "." + strconv.Itoa(int(info.FileVersionLS&0xffff))
}

type systemInfo struct {
	ProcessorArchitecture     uint16
	Reserved                  uint16
	PageSize                  uint32
	MinimumApplicationAddress uintptr
	MaximumApplicationAddress uintptr
	ActiveProcessorMask       uintptr
	NumberOfProcessors        uint32
	ProcessorType             uint32
	AllocationGranularity     uint32
	ProcessorLevel            uint16
	ProcessorRevision         uint16
}

func nativeArch() string {
	var si systemInfo
	if procGetNativeSystemInfo.Find() != nil {
		return "unknown"
	}
	procGetNativeSystemInfo.Call(uintptr(unsafe.Pointer(&si)))
	switch si.ProcessorArchitecture {
	case 9:
		return "x64"
	case 0:
		return "x86"
	case 12:
		return "arm64"
	case 5:
		return "arm"
	}
	return "unknown"
}

func is64BitOS() bool {
	a := nativeArch()
	return a == "x64" || a == "arm64"
}

func uptime() time.Duration {
	if procGetTickCount64.Find() != nil {
		return 0
	}
	ms, _, _ := procGetTickCount64.Call()
	return time.Duration(ms) * time.Millisecond
}

func collectHost() HostInfo {
	h := HostInfo{Interfaces: []NetIf{}}
	tcpip := `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	h.Hostname = regString(registry.LOCAL_MACHINE, tcpip, "Hostname")
	if h.Hostname == "" {
		h.Hostname, _ = os.Hostname()
	}
	h.Domain = regString(registry.LOCAL_MACHINE, tcpip, "Domain")
	if h.Domain == "" {
		h.Domain = regString(registry.LOCAL_MACHINE, tcpip, "NV Domain")
	}
	if h.Domain != "" {
		h.FQDN = strings.ToLower(h.Hostname + "." + h.Domain)
	} else {
		h.FQDN = strings.ToLower(h.Hostname)
	}
	h.MachineGUID = regString(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid")

	up := uptime()
	if up > 0 {
		h.UptimeSec = int64(up / time.Second)
		boot := time.Now().Add(-up).UTC().Truncate(time.Second)
		h.LastBootAt = &boot
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
				continue
			}
			n := NetIf{Name: ifc.Name, MAC: ifc.HardwareAddr.String(), IPs: []string{}}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				ipnet, ok := a.(*net.IPNet)
				if !ok || ipnet.IP.IsLinkLocalUnicast() || ipnet.IP.IsLoopback() {
					continue
				}
				n.IPs = append(n.IPs, ipnet.IP.String())
			}
			if len(n.IPs) > 0 {
				h.Interfaces = append(h.Interfaces, n)
			}
		}
	}
	return h
}

func collectReboot() RebootInfo {
	r := RebootInfo{Reasons: []string{}}
	if regKeyExists(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) {
		r.Reasons = append(r.Reasons, "cbs")
	}
	if regKeyExists(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`) {
		r.Reasons = append(r.Reasons, "windows_update")
	}
	if k, err := regOpen(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, view64); err == nil {
		if vals, _, err := k.GetStringsValue("PendingFileRenameOperations"); err == nil && len(vals) > 0 {
			r.Reasons = append(r.Reasons, "file_rename")
		}
		k.Close()
	}
	for _, reason := range r.Reasons {
		if reason == "cbs" || reason == "windows_update" {
			r.Pending = true
		}
	}
	return r
}

func collectWUConfig() WUInfo {
	w := WUInfo{Scans: []WUScan{}}
	const pol = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	if k, err := regOpen(registry.LOCAL_MACHINE, pol, view64); err == nil {
		w.WSUSServer = keyString(k, "WUServer")
		w.TargetGroup = keyString(k, "TargetGroup")
		if n, ok := keyInt(k, "DoNotConnectToWindowsUpdateInternetLocations"); ok {
			w.DoNotConnectToWUInet = n == 1
		}
		if n, ok := keyInt(k, "DeferQualityUpdates"); ok && n == 1 {
			w.DeferQualityDays, _ = keyInt(k, "DeferQualityUpdatesPeriodInDays")
		}
		if n, ok := keyInt(k, "DeferFeatureUpdates"); ok && n == 1 {
			w.DeferFeatureDays, _ = keyInt(k, "DeferFeatureUpdatesPeriodInDays")
		}
		k.Close()
	}
	if k, err := regOpen(registry.LOCAL_MACHINE, pol+`\AU`, view64); err == nil {
		if n, ok := keyInt(k, "UseWUServer"); ok {
			w.UseWUServer = n == 1
		}
		if n, ok := keyInt(k, "NoAutoUpdate"); ok {
			w.NoAutoUpdate = n == 1
		}
		w.AUOptions, _ = keyInt(k, "AUOptions")
		k.Close()
	}
	w.ServiceStartType = "unknown"
	if n, ok := regInt(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\wuauserv`, "Start"); ok {
		switch n {
		case 2:
			w.ServiceStartType = "auto"
		case 3:
			w.ServiceStartType = "manual"
		case 4:
			w.ServiceStartType = "disabled"
		}
	}
	return w
}

// wsusInUse reports whether the host is pointed at WSUS by policy.
func (w WUInfo) wsusInUse() bool {
	return w.UseWUServer && w.WSUSServer != ""
}
