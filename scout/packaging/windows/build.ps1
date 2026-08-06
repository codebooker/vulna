<#
.SYNOPSIS
    Builds and optionally signs the VulnaAgent MSI.

.DESCRIPTION
    Must run on Windows with the WiX Toolset v4+ and the Go toolchain available.
    The Go build is reproducible-ish by design: CGO is disabled and the version is
    stamped from the tag rather than read from the working tree.

    Signing is a separate, explicit step. An unsigned agent MSI will trip
    SmartScreen and, more importantly, gives an endpoint no way to tell a genuine
    package from a substituted one — so treat the unsigned path as development
    only.

.PARAMETER Version
    Product version in MSI form (major.minor.build), e.g. 0.1.0.

.PARAMETER Architecture
    amd64 (default) or arm64.

.PARAMETER CertificateThumbprint
    Optional. When supplied, both the executable and the MSI are Authenticode
    signed and timestamped. The executable must be signed before the MSI is built,
    or the MSI carries an unsigned payload.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64',
    [string]$CertificateThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$scoutRoot = Resolve-Path (Join-Path $PSScriptRoot '..' '..')
$outputDir = Join-Path $scoutRoot 'bin'
$binaryName = "vulnaagent-windows-$Architecture.exe"
$binaryPath = Join-Path $outputDir $binaryName
$trayName = "vulnatray-windows-$Architecture.exe"
$trayPath = Join-Path $outputDir $trayName
$msiPath = Join-Path $outputDir "VulnaAgent-$Version-$Architecture.msi"

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

Write-Host "Building $binaryName"
Push-Location $scoutRoot
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $Architecture
    # -s -w drops the symbol table and DWARF: smaller binary, and nothing an
    # endpoint needs at runtime.
    $commit = (& git rev-parse --short HEAD 2>$null); if (-not $commit) { $commit = 'unknown' }
    $built = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $info = 'github.com/codebooker/vulna/scout/internal/buildinfo'
    # The commit is stamped so a deployed agent can be identified from the tray and
    # from VulnaDash, rather than every build reporting the same version string.
    $stamp = "-X $info.Version=$Version -X $info.Commit=$commit -X $info.Date=$built"
    & go build -trimpath -ldflags "-s -w $stamp" -o $binaryPath ./cmd/vulnaagent
    if ($LASTEXITCODE -ne 0) { throw "go build failed with exit code $LASTEXITCODE" }

    # -H windowsgui so the tray does not flash a console window at every logon.
    Write-Host "Building $trayName"
    & go build -trimpath -ldflags "-s -w $stamp -H windowsgui" -o $trayPath ./cmd/vulnatray
    if ($LASTEXITCODE -ne 0) { throw "tray build failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
    Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
}

function Invoke-Sign([string]$Path) {
    if (-not $CertificateThumbprint) { return }
    Write-Host "Signing $Path"
    # SHA-256 throughout, and always timestamped: without a timestamp the
    # signature stops validating the moment the certificate expires.
    & signtool sign /fd SHA256 /td SHA256 /tr $TimestampUrl /sha1 $CertificateThumbprint $Path
    if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit code $LASTEXITCODE" }
}

# Both executables are signed first so the MSI embeds signed payloads.
Invoke-Sign $binaryPath
Invoke-Sign $trayPath

Write-Host "Building $msiPath"
& wix build `
    (Join-Path $PSScriptRoot 'vulnaagent.wxs') `
    -arch $(if ($Architecture -eq 'arm64') { 'arm64' } else { 'x64' }) `
    -d "ProductVersion=$Version" `
    -d "AgentBinary=$binaryPath" `
    -d "TrayBinary=$trayPath" `
    -d "IconFile=$(Join-Path $PSScriptRoot 'vulna.ico')" `
    -d "LicenseRtf=$(Join-Path $PSScriptRoot 'License.rtf')" `
    -ext WixToolset.Util.wixext `
    -ext WixToolset.UI.wixext `
    -o $msiPath
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }

Invoke-Sign $msiPath

Write-Host ''
Write-Host "Built $msiPath"
if (-not $CertificateThumbprint) {
    Write-Warning 'This package is UNSIGNED. Do not deploy it to endpoints.'
}
