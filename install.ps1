<#
.SYNOPSIS
  One-command global install of EnumGrid for Windows.

.DESCRIPTION
  Creates a private, isolated Python environment, installs EnumGrid and ALL of
  its dependencies into it (the web UI is prebuilt and bundled, so no Node.js is
  needed), and puts a single `enumgrid` command on your PATH. After this you can
  run `enumgrid` from any terminal; you never need to come back to this folder.

  The only thing EnumGrid uses from outside is the optional `nmap` binary (for
  full scan fidelity). Without it EnumGrid falls back to a built-in scanner, so
  installation never fails on its account.

.PARAMETER All
  Also install the optional integrations (AWS, Active Directory, SMB, passive
  capture, AI copilot providers).

.PARAMETER Dir
  Install location (default: %LOCALAPPDATA%\EnumGrid).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1

.NOTES
  Authorized use only. Scan networks you own or are explicitly permitted to test.
#>
[CmdletBinding()]
param(
  [switch]$All,
  [string]$Dir = (Join-Path $env:LOCALAPPDATA 'EnumGrid')
)

$ErrorActionPreference = 'Stop'
function Say($m)  { Write-Host "> $m"  -ForegroundColor Cyan }
function OK($m)   { Write-Host "+ $m"  -ForegroundColor Green }
function Warn($m) { Write-Host "! $m"  -ForegroundColor Yellow }
function Die($m)  { Write-Host "x $m"  -ForegroundColor Red; exit 1 }

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$Extra = if ($All) { 'all' } else { 'web' }
$Venv  = Join-Path $Dir 'venv'

# --------------------------------------------------------------------------- #
# 1) A suitable Python (3.10+): prefer the py launcher, then python.
# --------------------------------------------------------------------------- #
Say 'Looking for Python 3.10 or newer...'
$Py = $null
foreach ($cand in @(@('py','-3'), @('python'), @('python3'))) {
  $exe = $cand[0]
  if (Get-Command $exe -ErrorAction SilentlyContinue) {
    $args = @()
    if ($cand.Count -gt 1) { $args += $cand[1] }
    $args += @('-c', 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,10) else 1)')
    & $exe @args 2>$null
    if ($LASTEXITCODE -eq 0) { $Py = $cand; break }
  }
}
if (-not $Py) { Die 'Python 3.10+ is required. Install it from https://www.python.org/downloads/ (tick "Add to PATH") and re-run.' }
OK ("Python found: {0}" -f ($Py -join ' '))

# --------------------------------------------------------------------------- #
# 2) Isolated environment + install (dependencies bundled; no Node needed)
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
Say 'Installing EnumGrid and all dependencies (this can take a minute)...'
& $VenvPy -m pip install --upgrade pip | Out-Null
& $VenvPy -m pip install --upgrade --force-reinstall ".[$Extra]"
if ($LASTEXITCODE -ne 0) { Die 'Installation failed. See the pip output above.' }
OK "EnumGrid installed into $Venv"

# --------------------------------------------------------------------------- #
# 3) Put `enumgrid` on PATH via a shim.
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
$env:Path = "$Bin;$env:Path"  # usable in this session immediately

# --------------------------------------------------------------------------- #
# 4) Optional: nmap (full scan fidelity; EnumGrid works without it)
# --------------------------------------------------------------------------- #
if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) {
  Warn 'nmap is not installed (optional). EnumGrid uses a built-in scanner without it.'
  Write-Host '   Full fidelity:  winget install Insecure.Nmap   (or https://nmap.org/download)' -ForegroundColor DarkGray
}

# --------------------------------------------------------------------------- #
# Done
# --------------------------------------------------------------------------- #
Write-Host ''
Write-Host '====================================================' -ForegroundColor Green
OK 'EnumGrid is installed.'
Write-Host '   Launch the web cockpit:   enumgrid'
Write-Host '   Run a terminal scan:      enumgrid 192.168.1.0/24'
Write-Host '   All options:              enumgrid --help'
Write-Host '====================================================' -ForegroundColor Green
Write-Host ''
