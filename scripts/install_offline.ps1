<#
.SYNOPSIS
  Install EnumGrid on a Windows machine with NO internet.

.DESCRIPTION
  Shipped inside the offline bundle produced by make_offline_bundle.sh. It
  installs EnumGrid and every dependency from the bundled wheelhouse using
  `pip --no-index`, so PyPI is never contacted. The web UI is prebuilt and
  bundled, so Node.js is never needed. It then puts a single `enumgrid` command
  on your PATH.

  Requirement on the offline machine: a Python 3.10+ interpreter from
  python.org (tick "Add python.exe to PATH" during its install). Nothing else.
  nmap is optional; EnumGrid falls back to a built-in scanner without it.

.PARAMETER Dir
  Install location (default: %LOCALAPPDATA%\EnumGrid).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install_offline.ps1

.NOTES
  Authorized use only. Scan networks you own or are explicitly permitted to test.
#>
[CmdletBinding()]
param(
  [string]$Dir = (Join-Path $env:LOCALAPPDATA 'EnumGrid')
)

$ErrorActionPreference = 'Stop'
function Say($m)  { Write-Host "> $m"  -ForegroundColor Cyan }
function OK($m)   { Write-Host "+ $m"  -ForegroundColor Green }
function Warn($m) { Write-Host "! $m"  -ForegroundColor Yellow }
function Die($m)  { Write-Host "x $m"  -ForegroundColor Red; exit 1 }

$Here       = Split-Path -Parent $MyInvocation.MyCommand.Path
$Wheelhouse = Join-Path $Here 'wheelhouse'
if (-not (Test-Path $Wheelhouse)) { Die 'wheelhouse\ not found next to this script. Unpack the whole bundle and run it from inside.' }

# Which profile was bundled (all or web). Default to all.
$Extra = 'all'
$ExtraFile = Join-Path $Here 'EXTRA'
if (Test-Path $ExtraFile) { $Extra = (Get-Content $ExtraFile -Raw).Trim() }
if (-not $Extra) { $Extra = 'all' }

$Venv = Join-Path $Dir 'venv'

# --------------------------------------------------------------------------- #
# 1) A suitable Python (3.10+): prefer the py launcher, then python.
# --------------------------------------------------------------------------- #
Say 'Looking for Python 3.10 or newer...'
$Py = $null
foreach ($cand in @(@('py','-3'), @('python'), @('python3'))) {
  $exe = $cand[0]
  if (Get-Command $exe -ErrorAction SilentlyContinue) {
    $probe = @()
    if ($cand.Count -gt 1) { $probe += $cand[1] }
    $probe += @('-c', 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,10) else 1)')
    & $exe @probe 2>$null
    if ($LASTEXITCODE -eq 0) { $Py = $cand; break }
  }
}
if (-not $Py) { Die 'Python 3.10+ is required. Install it from python.org (tick "Add to PATH") from your offline media, then re-run.' }
OK ("Python found: {0}" -f ($Py -join ' '))

# Warn (do not fail) if this Python version was not among the bundle's targets.
$verArgs = @()
if ($Py.Count -gt 1) { $verArgs += $Py[1..($Py.Count-1)] }
$verArgs += @('-c','import sys;print("%d.%d"%sys.version_info[:2])')
$PyVer = (& $Py[0] @verArgs 2>$null)
$PyversFile = Join-Path $Here 'PYVERS'
if ((Test-Path $PyversFile) -and $PyVer) {
  $built = (Get-Content $PyversFile | ForEach-Object { $_.Trim() }) -ne ''
  if ($built -and ($built -notcontains $PyVer)) {
    Warn "This machine has Python $PyVer, but the bundle was built for: $($built -join ', ')."
    Warn "If the install fails with 'not a supported wheel', rebuild the bundle with --python $PyVer."
  }
}

# --------------------------------------------------------------------------- #
# 2) Isolated environment
# --------------------------------------------------------------------------- #
$VenvPy = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $VenvPy)) {
  Say "Creating an isolated environment at $Dir ..."
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  $mkargs = @()
  if ($Py.Count -gt 1) { $mkargs += $Py[1] }
  $mkargs += @('-m','venv',$Venv)
  & $Py[0] @mkargs
  if ($LASTEXITCODE -ne 0) { Die 'Could not create the Python environment.' }
}

# --------------------------------------------------------------------------- #
# 3) Bootstrap pip from the bundled wheel if the venv has none (rare on Windows)
# --------------------------------------------------------------------------- #
& $VenvPy -m pip --version *> $null
if ($LASTEXITCODE -ne 0) {
  Say 'Bootstrapping pip from the bundled wheel ...'
  $PipWhl = Get-ChildItem -Path $Wheelhouse -Filter 'pip-*.whl' | Sort-Object Name | Select-Object -Last 1
  if (-not $PipWhl) { Die 'No pip wheel in the bundle and the environment has no pip.' }
  & $VenvPy (Join-Path $PipWhl.FullName 'pip') install --no-index --find-links $Wheelhouse pip setuptools wheel
  if ($LASTEXITCODE -ne 0) { Die 'Could not bootstrap pip from the bundle.' }
}

# --------------------------------------------------------------------------- #
# 4) Install EnumGrid and all dependencies, entirely from the wheelhouse
# --------------------------------------------------------------------------- #
Say "Installing EnumGrid [$Extra] from the bundled wheels (no internet) ..."
& $VenvPy -m pip install --no-index --find-links $Wheelhouse "enumgrid[$Extra]"
if ($LASTEXITCODE -ne 0) { Die 'Offline install failed. See the pip output above.' }
OK "EnumGrid installed into $Venv"

# --------------------------------------------------------------------------- #
# 5) Put `enumgrid` on PATH via a shim.
# --------------------------------------------------------------------------- #
$Bin = Join-Path $Dir 'bin'
New-Item -ItemType Directory -Force -Path $Bin | Out-Null
$Shim = Join-Path $Bin 'enumgrid.cmd'
$EnumExe = Join-Path $Venv 'Scripts\enumgrid.exe'
Set-Content -Path $Shim -Encoding ASCII -Value @(
  '@echo off',
  ('"{0}" %*' -f $EnumExe)
)
OK "Created command shim: $Shim"

$UserPath = [Environment]::GetEnvironmentVariable('Path','User')
if (-not $UserPath) { $UserPath = '' }
if (($UserPath -split ';') -notcontains $Bin) {
  [Environment]::SetEnvironmentVariable('Path', ("{0};{1}" -f $Bin, $UserPath).TrimEnd(';'), 'User')
  OK "Added $Bin to your user PATH."
  Warn 'Open a NEW terminal so the "enumgrid" command is found.'
}
$env:Path = "$Bin;$env:Path"

# --------------------------------------------------------------------------- #
# 6) Optional bits: nmap (scan fidelity) and Ollama (the offline AI copilot)
# --------------------------------------------------------------------------- #
if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
  Warn 'nmap is not installed (optional). EnumGrid uses a built-in scanner without it.'
}
if ($Extra -eq 'all') {
  if (Get-Command ollama -ErrorAction SilentlyContinue) {
    OK 'Ollama found: the AI copilot works offline once a model is present (see README.md).'
  } else {
    Warn 'Ollama not found. The AI copilot is optional; install Ollama and copy a model across to use it offline (see README.md).'
  }
}

# --------------------------------------------------------------------------- #
# Done
# --------------------------------------------------------------------------- #
Write-Host ''
Write-Host '====================================================' -ForegroundColor Green
OK 'EnumGrid is installed, fully offline.'
Write-Host '   Launch the web cockpit:   enumgrid'
Write-Host '   Run a terminal scan:      enumgrid 192.168.1.0/24'
Write-Host '   All options:              enumgrid --help'
Write-Host '====================================================' -ForegroundColor Green
Write-Host ''
