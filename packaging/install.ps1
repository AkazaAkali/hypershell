# Hypershell installer for Windows (x64). Linux/macOS: packaging/install.sh.
#
# Download and run:
#   irm https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.ps1 | iex
#
# Or from a downloaded copy:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Version v0.1.0]
#       [-VenvDir .\.venv] [-SkipSdk] [-SdkOnly] [-InstallDir DIR] [-AddPath]
#
# Every downloaded file is verified against the release's SHA256SUMS before
# anything is extracted or executed.

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$VenvDir = ".\.venv",
    [switch]$SkipSdk,
    [switch]$SdkOnly,
    [string]$InstallDir = "",
    [switch]$AddPath
)

$ErrorActionPreference = 'Stop'
$repo = 'openeuler/hypershell'
$downloadBase = "https://gitcode.com/$repo/releases/download"
$apiUrl = "https://api.gitcode.com/api/v5/repos/$repo/releases"

function Fail([string]$Message) { throw "install.ps1: $Message" }
function Note([string]$Message) { Write-Host "install.ps1: $Message" }

if (-not $Version) {
    $releases = Invoke-RestMethod -Uri $apiUrl
    if (-not $releases -or $releases.Count -lt 1) { Fail "no release found at $apiUrl" }
    # Prefer the newest stable release; fall back to the newest pre-release.
    $stable = $releases | Where-Object { -not $_.prerelease } | Select-Object -First 1
    $chosen = if ($stable) { $stable } else { $releases[0] }
    if ($chosen.prerelease) {
        Write-Warning "install.ps1: only pre-release versions exist; installing $($chosen.tag_name)"
    }
    $Version = $chosen.tag_name
}
$versionNumber = $Version.TrimStart('v')
Note "installing release $Version"

$machine = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
if ($machine -ne [System.Runtime.InteropServices.Architecture]::X64) {
    Fail "unsupported architecture $machine; this installer targets x64"
}

$work = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("hypershell-install-" + [guid]::NewGuid().ToString('N')))
try {
    function Save-File([string]$Name) {
        $destination = Join-Path $work $Name
        Note "downloading $Name"
        Invoke-WebRequest -Uri "$downloadBase/$Version/$Name" -OutFile $destination
        return $destination
    }

    function Assert-Checksum([string]$File, [string]$SumsFile) {
        $name = [System.IO.Path]::GetFileName($File)
        $expected = (Get-Content $SumsFile | Where-Object { $_ -match "(^|/)$([regex]::Escape($name))`$" } |
            Select-Object -First 1) -replace '^\s*([0-9a-f]+).*$', '$1'
        if (-not $expected) { Fail "no checksum recorded for $name" }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLower()
        if ($actual -ne $expected) { Fail "checksum mismatch for ${name}: expected $expected, got $actual" }
    }

    $sums = Save-File 'SHA256SUMS.windows'
    $wheel = Save-File "hypershell_runtime-$versionNumber-py3-none-win_amd64.whl"
    Assert-Checksum $wheel $sums

    if (-not $SdkOnly) {
        $zip = Save-File "hypershell-$versionNumber-windows-x86_64.zip"
        Assert-Checksum $zip $sums
    }

    # --- standalone CLI --------------------------------------------------------

    if (-not $SdkOnly) {
        if (-not $InstallDir) {
            $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\hypershell'
        }
        Note "extracting the CLI to $InstallDir"
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Expand-Archive -Path $zip -DestinationPath $InstallDir -Force
        $cli = Join-Path $InstallDir 'hypershell.exe'
        if (-not (Test-Path $cli)) { Fail "hypershell.exe missing after extraction" }
        & $cli --version
        if ($AddPath) {
            $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            if ($userPath -notlike "*$InstallDir*") {
                [Environment]::SetEnvironmentVariable('Path', "$userPath;$InstallDir", 'User')
                Note "added $InstallDir to the user PATH (new terminals only)"
            }
        } else {
            Note "CLI location: $cli (not on PATH; re-run with -AddPath to add it)"
        }
    }

    # --- Python SDK ------------------------------------------------------------

    if (-not $SkipSdk) {
        $python = Get-Command python -ErrorAction SilentlyContinue
        if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
        if (-not $python) { Fail "Python 3.11+ is required for the SDK; install it from python.org" }
        $version = & $python.Source -c "import sys; print('%d.%d.%d' % sys.version_info[:3])"
        if ($version -lt '3.11.0') { Fail "the SDK needs Python 3.11 or newer (found $version)" }

        $venvPython = Join-Path $VenvDir 'Scripts\python.exe'
        if (-not (Test-Path $venvPython)) {
            Note "creating virtualenv $VenvDir"
            & $python.Source -m venv $VenvDir
            if ($LASTEXITCODE -ne 0) { Fail "virtualenv creation failed" }
        }
        Note "installing the SDK wheel into $VenvDir"
        & $venvPython -m pip install --quiet --upgrade $wheel
        if ($LASTEXITCODE -ne 0) { Fail "pip install failed" }
        & $venvPython -c 'import hypershell; print("SDK", hypershell.__version__, "ready")'
        if ($LASTEXITCODE -ne 0) { Fail "SDK import verification failed" }
    }

    Write-Host ''
    Write-Host 'install.ps1: done.'
    if (-not $SkipSdk) { Write-Host "  Python SDK:  $VenvDir\Scripts\Activate.ps1" }
    Write-Host '  Documentation: https://gitcode.com/openeuler/hypershell (docs/)'
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
