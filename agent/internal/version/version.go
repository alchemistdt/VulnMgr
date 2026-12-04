// Package version is stamped at build time via -ldflags "-X".
package version

import (
	"runtime"
	"strings"
)

var (
	Version = "0.1.0-dev"
	build   = "" // "modern" or "legacy"; set by build.ps1
)

// Build reports which toolchain line produced this binary.
func Build() string {
	if build != "" {
		return build
	}
	if strings.HasPrefix(runtime.Version(), "go1.20") {
		return "legacy"
	}
	return "modern"
}

func UserAgent() string {
	return "VulnMgrAgent/" + Version + " (" + Build() + "; " + runtime.GOARCH + ")"
}
