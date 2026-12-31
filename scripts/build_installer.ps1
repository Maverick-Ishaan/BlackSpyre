<#
.SYNOPSIS
    Compiles BlackSpyreSetup-0.3.0-win-x64-test.exe via Inno Setup 6 (iscc.exe).
    Fails closed if portable package or Inno Setup 6 is not installed.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.3.0"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PortableDir = Join-Path $RepoRoot "portable-output\BlackSpyre-$Version-win-x64-test"
$IssFile = Join-Path $RepoRoot "installer\BlackSpyre.iss"

if (-not (Test-Path (Join-Path $PortableDir "BlackSpyre.exe"))) {
    throw "Missing portable package at $PortableDir. Run scripts\build_portable.ps1 first."
}

$IsccPath = $null
$IsccCmd = Get-Command iscc -ErrorAction SilentlyContinue
if ($IsccCmd) {
    $IsccPath = $IsccCmd.Source
} else {
    $Candidates = @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )
    $IsccPath = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $IsccPath) {
    throw "Inno Setup 6 (iscc.exe) is not installed. Approve and install JRSoftware.InnoSetup before building the installer."
}

& $IsccPath $IssFile
if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed." }

$SetupExe = Join-Path $RepoRoot "installer-output\BlackSpyreSetup-$Version-win-x64-test.exe"
$Hash = (Get-FileHash -Path $SetupExe -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "==> SUCCESS: $SetupExe"
Write-Host "==> SHA256:  $Hash"
