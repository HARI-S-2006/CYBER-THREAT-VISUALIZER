<# 
.SYNOPSIS
    Stops all Cyber Threat Visualizer services
.DESCRIPTION
    Stops all running services belonging to this project only:
    Backend, Packet Sniffer, Frontend, and Docker Compose containers.
#>
param(
    [switch]$RemoveVolumes,
    [switch]$SkipPrompts
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   CYBER THREAT VISUALIZER - STOP ALL SERVICES" -ForegroundColor Cyan
Write-Host "============================================================"
Write-Host ""
Write-Host "[INFO] Project Root: $ProjectRoot" -ForegroundColor Yellow
Write-Host "[INFO] Stopping project services..." -ForegroundColor Yellow

# Stop Python processes belonging strictly to this project
Write-Host "[INFO] Stopping project Python processes..." -ForegroundColor Yellow
$pythonProcesses = Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" -ErrorAction SilentlyContinue | Where-Object {
    ($_.ExecutablePath -and $_.ExecutablePath -like "$ProjectRoot*") -or
    ($_.CommandLine -and (
        $_.CommandLine -like "*backend.api.main*" -or
        $_.CommandLine -like "*backend.sniffer.packet_sniffer*" -or
        $_.CommandLine -like "*mock_ddos_redis.py*" -or
        $_.CommandLine -like "*$ProjectRoot*"
    ))
}
if ($pythonProcesses) {
    foreach ($proc in $pythonProcesses) {
        Write-Host "  Stopping Python PID $($proc.ProcessId)..." -ForegroundColor Yellow
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] Stopped project Python processes" -ForegroundColor Green
} else {
    Write-Host "[INFO] No project Python processes running" -ForegroundColor Yellow
}

# Stop Node.js (Vite) processes belonging strictly to this project
Write-Host "[INFO] Stopping project Node.js processes..." -ForegroundColor Yellow
$nodeProcesses = Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and (
        $_.CommandLine -like "*$ProjectRoot*" -or
        $_.CommandLine -like "*cyber-threat-visualizer*vite*"
    )
}
if ($nodeProcesses) {
    foreach ($proc in $nodeProcesses) {
        Write-Host "  Stopping Node PID $($proc.ProcessId)..." -ForegroundColor Yellow
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] Stopped project Node.js processes" -ForegroundColor Green
} else {
    Write-Host "[INFO] No project Node.js processes running" -ForegroundColor Yellow
}

# Stop Docker Compose infrastructure for this project
Write-Host "[INFO] Stopping project Docker Compose services..." -ForegroundColor Yellow
if ($RemoveVolumes) {
    docker compose down -v --remove-orphans
} else {
    docker compose down --remove-orphans
}
if ($LASTEXITCODE -eq 0) {
    Write-Host "[OK] Docker Compose services stopped" -ForegroundColor Green
} else {
    Write-Warning "docker compose down returned exit code $LASTEXITCODE"
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "All project services stopped." -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
if (-not $SkipPrompts) {
    Read-Host "Press Enter to exit"
}
