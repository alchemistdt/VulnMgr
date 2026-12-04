<#
.SYNOPSIS
  Builds the VulnMgr agent.
    dist\vmagent-setup.exe                 universal installer (Go 1.20, 32-bit): runs on every supported
                                           Windows, detects the host and installs one of the agents below
    dist\vmagent-windows-amd64.exe         modern Go  -> Windows 10/11, Server 2016+
    dist\vmagent-legacy-windows-amd64.exe  Go 1.20.x  -> Win7 SP1, 8.1, Server 2008 R2 SP1, 2012/2012 R2 (x64)
    dist\vmagent-legacy-windows-386.exe    Go 1.20.x  -> 32-bit Windows
.EXAMPLE
  .\build.ps1 -Version 0.1.0
#>
param(
    [string]$Version = "0.1.0",
    [string]$LegacyGo = "go1.20.14"
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
$legacyExe = Join-Path (go env GOPATH) "bin\$LegacyGo.exe"
if (-not (Test-Path $legacyExe)) {
    throw "Legacy toolchain not found. Install it with: go install golang.org/dl/$LegacyGo@latest; $LegacyGo download"
}

$dist = Join-Path $PSScriptRoot "dist"
$payload = Join-Path $PSScriptRoot "cmd\vmsetup\payload"
New-Item -ItemType Directory -Force $dist | Out-Null
$env:GOOS = "windows"
$env:CGO_ENABLED = "0"

function Invoke-GoBuild([string]$GoExe, [string]$Arch, [string]$BuildName, [string]$Out, [string]$Pkg = "./cmd/vmagent") {
    $env:GOARCH = $Arch
    $ld = "-s -w -X vulnmgr/agent/internal/version.Version=$Version -X vulnmgr/agent/internal/version.build=$BuildName"
    & $GoExe build -trimpath -ldflags $ld -o (Join-Path $dist $Out) $Pkg
    if ($LASTEXITCODE -ne 0) { throw "build failed: $Out" }
    $size = [math]::Round((Get-Item (Join-Path $dist $Out)).Length / 1MB, 1)
    Write-Host ("  {0,-38} {1,5} MB  ({2})" -f $Out, $size, (& $GoExe version))
}

function Compress-ToPayload([string]$Name) {
    $src = [IO.File]::OpenRead((Join-Path $dist $Name))
    $dst = [IO.File]::Create((Join-Path $payload "$Name.gz"))
    $gz = New-Object IO.Compression.GZipStream($dst, [IO.Compression.CompressionLevel]::Optimal)
    try { $src.CopyTo($gz) } finally { $gz.Dispose(); $dst.Dispose(); $src.Dispose() }
}

Write-Host "Building VulnMgr agent $Version"
$agents = "vmagent-windows-amd64.exe", "vmagent-legacy-windows-amd64.exe", "vmagent-legacy-windows-386.exe"
Invoke-GoBuild "go"       "amd64" "modern" $agents[0]
Invoke-GoBuild $legacyExe "amd64" "legacy" $agents[1]
Invoke-GoBuild $legacyExe "386"   "legacy" $agents[2]

# Universal installer: the three agents go inside it, compressed, plus an asInvoker manifest
# (otherwise Windows installer detection demands elevation for any 32-bit "*setup*.exe").
$agents | ForEach-Object { Compress-ToPayload $_ }
$syso = Join-Path $PSScriptRoot "cmd\vmsetup\rsrc_windows_386.syso"
Remove-Item Env:GOARCH
& go run ./tools/mksyso -arch 386 -manifest (Join-Path $PSScriptRoot "cmd\vmsetup\vmsetup.manifest") -o $syso
if ($LASTEXITCODE -ne 0) { throw "manifest resource generation failed" }
Invoke-GoBuild $legacyExe "386" "setup" "vmagent-setup.exe" "./cmd/vmsetup"
Get-ChildItem $payload -Filter *.gz | Remove-Item
Remove-Item $syso

Remove-Item Env:GOARCH
Write-Host "Done. Copy dist\*.exe to the server's agent_builds directory to enable panel downloads."
