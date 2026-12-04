package collect

import (
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const uninstallPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// collectSoftware reads installed programs from:
//   - HKLM Uninstall, 64-bit and 32-bit views (machine-wide installs)
//   - HKU\<SID> Uninstall for every *loaded* user hive (per-user installs such as
//     Chrome/Zoom/VS Code user setups). Hives of logged-off users are not loaded on purpose:
//     loading NTUSER.DAT while a user logs on can give them a temporary profile.
//   - AppX/MSIX packages
//   - Office Click-to-Run (version + update channel)
//
// Win32_Product is deliberately NOT used: querying it triggers MSI consistency checks/repairs.
func collectSoftware() ([]Software, []CollectorError) {
	out := []Software{}
	errs := []CollectorError{}
	seen := map[string]bool{}
	add := func(s Software) {
		key := strings.ToLower(s.Source + "|" + s.Name + "|" + s.Version + "|" + s.Scope + "|" + s.UserSID + "|" + s.Arch)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, s)
	}

	native := "x86"
	if is64BitOS() {
		native = nativeArch()
	}
	if err := readUninstall(registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_64KEY, "machine", "", "", native, add); err != nil {
		errs = append(errs, CollectorError{Collector: "software_hklm64", Error: err.Error()})
	}
	if is64BitOS() {
		if err := readUninstall(registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_32KEY, "machine", "", "", "x86", add); err != nil {
			errs = append(errs, CollectorError{Collector: "software_hklm32", Error: err.Error()})
		}
	}

	for _, sid := range loadedUserSIDs() {
		user := lookupSID(sid)
		_ = readUninstall(registry.USERS, sid+`\`+uninstallPath, 0, "user", sid, user, "", add)
	}

	for _, s := range collectAppx() {
		add(s)
	}
	if s, ok := collectOfficeC2R(); ok {
		add(s)
	}
	return out, errs
}

func readUninstall(root registry.Key, path string, view uint32, scope, sid, user, arch string, add func(Software)) error {
	k, err := regOpen(root, path, view)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		sk, err := regOpen(k, name, view)
		if err != nil {
			continue
		}
		s, ok := readUninstallEntry(sk, name)
		sk.Close()
		if !ok {
			continue
		}
		s.Scope, s.UserSID, s.UserName, s.Arch = scope, sid, user, arch
		add(s)
	}
	return nil
}

func readUninstallEntry(k registry.Key, keyName string) (Software, bool) {
	name := keyString(k, "DisplayName")
	if name == "" {
		return Software{}, false
	}
	if n, ok := keyInt(k, "SystemComponent"); ok && n == 1 {
		return Software{}, false
	}
	// Child entries (patches, language packs of a parent product).
	if keyString(k, "ParentKeyName") != "" || keyString(k, "ParentDisplayName") != "" {
		return Software{}, false
	}
	switch strings.ToLower(keyString(k, "ReleaseType")) {
	case "update", "hotfix", "security update", "servicepack":
		return Software{}, false
	}
	s := Software{
		Name:            name,
		Version:         keyString(k, "DisplayVersion"),
		Publisher:       keyString(k, "Publisher"),
		InstallDate:     keyString(k, "InstallDate"),
		InstallLocation: keyString(k, "InstallLocation"),
		Source:          "registry",
	}
	if isGUIDKey(keyName) {
		s.ProductCode = strings.ToUpper(keyName)
	}
	return s, true
}

func isGUIDKey(s string) bool {
	return len(s) == 38 && s[0] == '{' && s[37] == '}' && s[9] == '-' && s[14] == '-' && s[19] == '-' && s[24] == '-'
}

// loadedUserSIDs lists real user hives currently loaded under HKEY_USERS.
func loadedUserSIDs() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	out := []string{}
	for _, n := range names {
		// S-1-5-21-* are local/domain accounts; S-1-12-1-* are Entra ID (Azure AD) accounts.
		if (strings.HasPrefix(n, "S-1-5-21-") || strings.HasPrefix(n, "S-1-12-1-")) && !strings.HasSuffix(n, "_Classes") {
			out = append(out, n)
		}
	}
	return out
}

func lookupSID(s string) string {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return ""
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain != "" {
		return domain + `\` + account
	}
	return account
}

// collectAppx reads Store/MSIX packages from the machine-wide AppX registry store.
// Package full name format: Name_Version_Arch_ResourceId_PublisherId.
func collectAppx() []Software {
	out := []Software{}
	const store = `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore`
	k, err := regOpen(registry.LOCAL_MACHINE, store, view64)
	if err != nil {
		return out
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	for _, sub := range subs {
		scope, sid := "", ""
		switch {
		case sub == "Applications":
			scope = "machine"
		case strings.HasPrefix(sub, "S-1-5-21-") || strings.HasPrefix(sub, "S-1-12-1-"):
			scope, sid = "user", sub
		default:
			continue // Staged, Deprovisioned, EndOfLife, InboxApplications...
		}
		sk, err := regOpen(k, sub, view64)
		if err != nil {
			continue
		}
		pkgs, _ := sk.ReadSubKeyNames(-1)
		sk.Close()
		user := ""
		if sid != "" {
			user = lookupSID(sid)
		}
		for _, full := range pkgs {
			if s, ok := parsePackageFullName(full); ok {
				s.Scope, s.UserSID, s.UserName = scope, sid, user
				out = append(out, s)
			}
		}
	}
	return out
}

func parsePackageFullName(full string) (Software, bool) {
	parts := strings.Split(full, "_")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" {
		return Software{}, false
	}
	if parts[3] != "" { // resource packages (language/scale splits) and bundles ("~")
		return Software{}, false
	}
	return Software{
		Name:      parts[0],
		Version:   parts[1],
		Arch:      parts[2],
		Publisher: parts[4], // publisher ID hash; the server maps it to a name later
		Source:    "appx",
		Extra:     map[string]string{"package_full_name": full},
	}, true
}

// collectOfficeC2R reports Microsoft 365 Apps / Office Click-to-Run. Its real build and
// update channel live here, not in any KB.
func collectOfficeC2R() (Software, bool) {
	k, err := regOpen(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Office\ClickToRun\Configuration`, view64)
	if err != nil {
		return Software{}, false
	}
	defer k.Close()
	version := keyString(k, "VersionToReport")
	if version == "" {
		return Software{}, false
	}
	return Software{
		Name:      "Microsoft Office Click-to-Run",
		Version:   version,
		Publisher: "Microsoft Corporation",
		Scope:     "machine",
		Arch:      keyString(k, "Platform"),
		Source:    "office_c2r",
		Extra: map[string]string{
			"product_release_ids": keyString(k, "ProductReleaseIds"),
			"cdn_base_url":        keyString(k, "CDNBaseUrl"),
			"update_channel":      keyString(k, "UpdateChannel"),
		},
	}, true
}
