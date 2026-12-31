<# 
.SYNOPSIS
    Starts Packet Sniffer (Scapy/Npcap) for Cyber Threat Visualizer
.DESCRIPTION
    Launches the packet capture module with Scapy/Npcap fallback mode.
    Requires Administrator privileges for live capture.
.REQUIRES
    - Run as Administrator
    - Npcap installed with WinPcap API-compatible Mode
    - Redis running on localhost:6379
    - Backend virtual environment
#>

param(
    [switch]$SkipPrompts,
    [switch]$Fallback
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   PACKET SNIFFER" -ForegroundColor Cyan
Write-Host "============================================================"
Write-Host ""

# Resolve project root dynamically
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot
Write-Host "[INFO] Project Root: $ProjectRoot" -ForegroundColor Yellow
Write-Host ""

# Check for Administrator
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Not running as Administrator - packet capture will fail"
    Write-Warning "Please re-run PowerShell as Administrator"
    if (-not $SkipPrompts -and -not $Fallback) {
        Read-Host "Press Enter to continue anyway, or Ctrl+C to exit"
    }
}
Write-Host ""

# Check Python venv
$pythonPath = "$ProjectRoot\backend\.venv\Scripts\python.exe"
if (-not (Test-Path $pythonPath)) {
    Write-Error "Python virtual environment not found. Run start-backend.ps1 first."
    exit 1
}

$pyVersion = & $pythonPath --version
Write-Host "[OK] Python: $pyVersion" -ForegroundColor Green
Write-Host ""

# Check Npcap
Write-Host "[INFO] Checking Npcap installation..." -ForegroundColor Yellow
$npcapPaths = @(
    "C:\Program Files\Npcap\npcap.dll",
    "C:\Program Files (x86)\Npcap\npcap.dll",
    "C:\Windows\System32\Npcap\npcap.dll"
)
$npcapFound = $false
foreach ($path in $npcapPaths) {
    if (Test-Path $path) {
        Write-Host "[OK] Npcap found at: $path" -ForegroundColor Green
        $npcapFound = $true
        break
    }
}
if (-not $npcapFound) {
    Write-Warning "Npcap not found. Packet capture may fail."
    Write-Warning "Install from https://npcap.com/ with 'WinPcap API-compatible Mode' checked"
    if (-not $Fallback) {
        Write-Host "[INFO] Enabling fallback mode automatically..." -ForegroundColor Yellow
        $Fallback = $true
    }
}
Write-Host ""

# Verify Redis connectivity
Write-Host "[INFO] Verifying Redis connectivity..." -ForegroundColor Yellow
$redisTest = & $pythonPath -c "
import redis
try:
    r = redis.Redis(host='localhost', port=6379, socket_timeout=2, protocol=2)
    print(r.ping())
except Exception as e:
    print(f'FAIL: {e}')
    exit(1)
"
if ($LASTEXITCODE -ne 0 -or $redisTest -notmatch "True") {
    Write-Error "Redis not accessible. Ensure infrastructure is running."
    exit 1
}
Write-Host "[OK] Redis connection verified" -ForegroundColor Green
Write-Host ""

# List interfaces first
Write-Host "[INFO] Available network interfaces:" -ForegroundColor Yellow
$env:PYTHONPATH = $ProjectRoot
& $pythonPath -m backend.sniffer.packet_sniffer --list-interfaces
Write-Host ""

# Start Packet Sniffer
$fallbackFlag = if ($Fallback) { "--fallback" } else { "" }
Write-Host "[INFO] Starting packet capture ($fallbackFlag)..." -ForegroundColor Yellow
Write-Host "[INFO] Press Ctrl+C to stop" -ForegroundColor Yellow
Write-Host ""

$env:PYTHONPATH = $ProjectRoot
& $pythonPath -m backend.sniffer.packet_sniffer $fallbackFlag