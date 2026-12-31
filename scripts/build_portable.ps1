<#
.SYNOPSIS
    Builds a clean, reproducible portable Windows x64 test distribution of BlackSpyre.
    Zero repo/venv/Node/Git/.NET-SDK dependency at runtime; fails closed on any leak.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.3.0",
    [string]$OutputRoot = "portable-output",
    [switch]$SkipUiBuild
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$UiDir = Join-Path $RepoRoot "ui"
$ShellProj = Join-Path $RepoRoot "desktop\BlackSpyre.Shell\BlackSpyre.Shell.csproj"
$PkgName = "BlackSpyre-$Version-win-x64-test"
$PkgDir = Join-Path (Join-Path $RepoRoot $OutputRoot) $PkgName

if (-not (Test-Path $VenvPython)) { throw "Missing .venv Python at $VenvPython" }
if (-not (Test-Path $ShellProj)) { throw "Missing desktop project at $ShellProj" }

Write-Host "==> Building BlackSpyre portable package: $PkgName"

# 1. Clean output folder
if (Test-Path $PkgDir) {
    Remove-Item -Path $PkgDir -Recurse -Force
}
New-Item -ItemType Directory -Path $PkgDir -Force | Out-Null

# 2. Build static frontend assets (Node is BUILD-TIME ONLY)
if (-not $SkipUiBuild) {
    Write-Host "==> Building React UI (ui/dist)..."
    Push-Location $UiDir
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "UI build failed." }
    } finally {
        Pop-Location
    }
}
$UiDist = Join-Path $UiDir "dist"
if (-not (Test-Path (Join-Path $UiDist "index.html"))) { throw "Missing compiled ui/dist/index.html" }

# 3. Publish self-contained .NET 8 win-x64 native shell (no .NET runtime prerequisite!)
Write-Host "==> Publishing self-contained BlackSpyre.exe (win-x64)..."
dotnet publish $ShellProj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -o $PkgDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed." }

# Remove optional WPF/XML docs unneeded at runtime (keep WinForms + Core + loader)
Get-ChildItem -Path $PkgDir -Filter "Microsoft.Web.WebView2.*.xml" -ErrorAction SilentlyContinue | Remove-Item -Force

# 4. Copy safe static UI assets & read-only default configs
Write-Host "==> Copying compiled ui/dist and read-only default configs..."
$PkgUiDist = Join-Path $PkgDir "ui\dist"
New-Item -ItemType Directory -Path $PkgUiDist -Force | Out-Null
Copy-Item -Path (Join-Path $UiDist "*") -Destination $PkgUiDist -Recurse -Force

$PkgCfg = Join-Path $PkgDir "config"
New-Item -ItemType Directory -Path $PkgCfg -Force | Out-Null
foreach ($sub in @("default", "rules", "sysmon")) {
    Copy-Item -Path (Join-Path $RepoRoot "config\$sub") -Destination (Join-Path $PkgCfg $sub) -Recurse -Force
}

# 5. Assemble private CPython 3.12 runtime (Option C: transparent, deterministic, AV-friendly)
Write-Host "==> Assembling private CPython 3.12 runtime..."
$PyBase = (& $VenvPython -c "import sys; print(sys.base_prefix)").Trim()
$PkgPy = Join-Path $PkgDir "python"
New-Item -ItemType Directory -Path $PkgPy -Force | Out-Null

foreach ($f in @("python.exe", "pythonw.exe", "python3.dll", "python312.dll", "vcruntime140.dll", "vcruntime140_1.dll", "LICENSE.txt")) {
    $srcFile = Join-Path $PyBase $f
    if (Test-Path $srcFile) {
        Copy-Item -Path $srcFile -Destination (Join-Path $PkgPy $f) -Force
    }
}

# Copy DLLs excluding Tk/Tcl GUI bloat
$PkgDlls = Join-Path $PkgPy "DLLs"
New-Item -ItemType Directory -Path $PkgDlls -Force | Out-Null
Get-ChildItem -Path (Join-Path $PyBase "DLLs") -File | Where-Object {
    $_.Name -notmatch '^(tcl|tk|_tkinter|winsound)'
} | Copy-Item -Destination $PkgDlls -Force

# Copy stdlib excluding test suites, Tk, idle, caches, and base site-packages
$PkgLib = Join-Path $PkgPy "Lib"
New-Item -ItemType Directory -Path $PkgLib -Force | Out-Null
$ExcludeStdlib = @("site-packages", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "pydoc_data", "__pycache__", "venv")
Get-ChildItem -Path (Join-Path $PyBase "Lib") | Where-Object {
    $ExcludeStdlib -notcontains $_.Name
} | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $PkgLib $_.Name) -Recurse -Force
}

# Copy ONLY runtime packages from .venv\Lib\site-packages (zero dev tools, zero editable links!)
$PkgSite = Join-Path $PkgLib "site-packages"
New-Item -ItemType Directory -Path $PkgSite -Force | Out-Null
$VenvSite = Join-Path $RepoRoot ".venv\Lib\site-packages"
$ExcludePkgRegex = '^(pytest|_pytest|pluggy|iniconfig|ruff|mypy|mypyc|librt|mypy_extensions|pathspec|pygments|httpx|httpcore|certifi|grpc_tools|grpcio_tools|types_protobuf|types_pyyaml|types-|setuptools|pkg_resources|_distutils_hack|pip|wheel|packaging|blackspyre|__editable__|__pycache__)'
Get-ChildItem -Path $VenvSite | Where-Object {
    $name = $_.Name
    if ($name -match $ExcludePkgRegex) { return $false }
    if ($name -match '\.pth$' -and $name -ne 'pywin32.pth') { return $false }
    if ($name -match '\.pyc$') { return $false }
    return $true
} | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination (Join-Path $PkgSite $_.Name) -Recurse -Force
}

# Install non-editable blackspyre package source directly into private site-packages
Copy-Item -Path (Join-Path $RepoRoot "src\blackspyre") -Destination (Join-Path $PkgSite "blackspyre") -Recurse -Force

# Strip any __pycache__ or .pyc or .pdb inside python/
Get-ChildItem -Path $PkgPy -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force
Get-ChildItem -Path $PkgPy -Recurse -File -Include "*.pyc", "*.pyo" | Remove-Item -Force

# 6. Copy licenses & generate CycloneDX SBOM (Python + .NET + UI runtime deps)
Write-Host "==> Writing licenses and CycloneDX SBOM..."
$PkgLic = Join-Path $PkgDir "licenses"
New-Item -ItemType Directory -Path $PkgLic -Force | Out-Null
Copy-Item -Path (Join-Path $RepoRoot "LICENSE") -Destination (Join-Path $PkgLic "LICENSE") -Force
Copy-Item -Path (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") -Destination (Join-Path $PkgLic "THIRD_PARTY_NOTICES.md") -Force
Copy-Item -Path (Join-Path $PyBase "LICENSE.txt") -Destination (Join-Path $PkgLic "CPYTHON_LICENSE.txt") -Force

$SbomPath = Join-Path $PkgLic "sbom.cyclonedx.json"
& $VenvPython -c @"
import json, pathlib, importlib.metadata as md, datetime
dev_skip = {'pytest','pluggy','iniconfig','ruff','mypy','mypy-extensions','librt','pathspec','pygments','httpx','httpcore','certifi','grpcio-tools','types-protobuf','types-pyyaml','setuptools','pip','packaging','blackspyre'}
components = [
    {'type':'application','name':'BlackSpyre','version':'$Version','licenses':[{'license':{'id':'Apache-2.0'}}]},
    {'type':'library','name':'cpython','version':'3.12.9','licenses':[{'license':{'id':'PSF-2.0'}}]},
    {'type':'library','name':'Microsoft.Web.WebView2','version':'1.0.2903.40','purl':'pkg:nuget/Microsoft.Web.WebView2@1.0.2903.40'},
    {'type':'library','name':'dotnet-runtime-win-x64','version':'8.0.x','licenses':[{'license':{'id':'MIT'}}]},
    {'type':'library','name':'react','version':'19.0.0','purl':'pkg:npm/react@19.0.0'},
    {'type':'library','name':'react-dom','version':'19.0.0','purl':'pkg:npm/react-dom@19.0.0'},
    {'type':'library','name':'cytoscape','version':'3.35.1','purl':'pkg:npm/cytoscape@3.35.1'},
]
for dist in sorted(md.distributions(), key=lambda d: d.metadata['Name'].lower()):
    name = dist.metadata['Name']
    if name.lower() in dev_skip:
        continue
    components.append({
        'type':'library',
        'name':name,
        'version':dist.version,
        'purl':f'pkg:pypi/{name.lower()}@{dist.version}',
    })
bom = {
    'bomFormat':'CycloneDX',
    'specVersion':'1.5',
    'version':1,
    'metadata':{'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat()},
    'components':components,
}
pathlib.Path(r'$SbomPath').write_text(json.dumps(bom, indent=2) + '\n', encoding='utf-8')
"@
if ($LASTEXITCODE -ne 0) { throw "SBOM generation failed." }

# 7. Fail-closed security / artifact hygiene check
Write-Host "==> Running fail-closed package security audit..."
$ForbiddenFiles = Get-ChildItem -Path $PkgDir -Recurse -File | Where-Object {
    $norm = $_.FullName.Replace('/', '\')
    if ($norm -match '\\python\\Lib\\site-packages\\grpc\\_cython\\_credentials\\roots\.pem$') {
        return $false  # Public root CA bundle shipped by grpcio (not a private key/secret)
    }
    $_.Extension -in @(".db", ".sqlite", ".sqlite3", ".dpapi", ".token", ".pem", ".key", ".pfx", ".p12") -or
    $norm -match '\\(\.git|node_modules|runtime|__pycache__)\\'
}
if ($ForbiddenFiles) {
    $ForbiddenFiles | ForEach-Object { Write-Error "FORBIDDEN FILE IN PACKAGE: $($_.FullName)" }
    throw "Package audit failed: forbidden artifacts detected."
}

# Verify private Python imports work cleanly with zero repo/venv dependency
Write-Host "==> Smoke-testing private Python runtime imports..."
$PkgPythonExe = Join-Path $PkgPy "python.exe"
$OldPath = $env:PATH
$OldPyPath = $env:PYTHONPATH
try {
    $env:PATH = "C:\Windows\System32;C:\Windows"
    Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    Push-Location "C:\"
    try {
        & $PkgPythonExe -c "import sys; assert 'D:\\\\BlackSpyre' not in sys.path; import blackspyre, blackspyre.tools.cli, blackspyre.api.app, blackspyre.sensor.runtime, grpc, fastapi, uvicorn, pydantic, yaml, win32evtlog; print('OK', blackspyre.__version__)"
        if ($LASTEXITCODE -ne 0) { throw "Private Python runtime import check failed." }
    } finally {
        Pop-Location
    }
} finally {
    $env:PATH = $OldPath
    if ($null -ne $OldPyPath) { $env:PYTHONPATH = $OldPyPath }
}

# 8. Generate SHA-256 package manifest
Write-Host "==> Generating SHA-256 package manifest..."
$TotalBytes = [int64]0
$ManifestEntries = Get-ChildItem -Path $PkgDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($PkgDir.Length + 1).Replace('\', '/')
    $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $TotalBytes += [int64]$_.Length
    [pscustomobject]@{ path = $rel; bytes = $_.Length; sha256 = $hash }
}
$ManifestPath = Join-Path $PkgDir "manifest.sha256.json"
[pscustomobject]@{
    package = $PkgName
    version = $Version
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    file_count = $ManifestEntries.Count
    total_bytes = $TotalBytes
    files = $ManifestEntries
} | ConvertTo-Json -Depth 5 | Set-Content -Path $ManifestPath -Encoding UTF8

$TotalMB = [math]::Round($TotalBytes / 1MB, 2)
Write-Host "==> SUCCESS: $PkgDir ($($ManifestEntries.Count) files, $TotalMB MB)"
