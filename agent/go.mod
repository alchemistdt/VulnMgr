module vulnmgr/agent

// Keep at 1.20: the legacy build (Win7 / 2008 R2 / 2012 R2) is compiled with Go 1.20.x,
// the last Go release that supports those systems. Do not use Go 1.21+ language
// features or std packages (slices, maps, log/slog, min/max builtins, range-over-int).
go 1.20

require (
	github.com/go-ole/go-ole v1.3.0
	golang.org/x/sys v0.15.0
)
