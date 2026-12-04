// Package winutil wraps the few Win32 calls the agent needs outside collection.
package winutil

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// RestrictDir sets a protected DACL on dir: full control for SYSTEM and Administrators only,
// inherited by every file inside it (agent key, config, state, queue, logs).
func RestrictDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

// IsElevated opens a real token handle (the GetCurrentProcessToken pseudo-handle
// only exists on Windows 8+ and would break the legacy build on Win7/2008 R2).
func IsElevated() bool {
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	return t.IsElevated()
}

var procSetPriorityClass = syscall.NewLazyDLL("kernel32.dll").NewProc("SetPriorityClass")

const belowNormalPriorityClass = 0x00004000

// LowerPriority keeps scans from competing with user workloads.
func LowerPriority() {
	h, err := windows.GetCurrentProcess()
	if err != nil {
		return
	}
	procSetPriorityClass.Call(uintptr(h), belowNormalPriorityClass)
}

var procMoveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

const movefileDelayUntilReboot = 0x4

// DeleteOnReboot schedules removal of a file or empty directory that is in use now.
func DeleteOnReboot(path string) error {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r, _, e := procMoveFileExW.Call(uintptr(unsafe.Pointer(p)), 0, movefileDelayUntilReboot)
	if r == 0 {
		return e
	}
	return nil
}
