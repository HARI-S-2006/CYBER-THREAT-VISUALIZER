<# 
.SYNOPSIS
    Starts Frontend (React + Vite + Three.js) for Cyber Threat Visualizer
.DESCRIPTION
    Installs npm dependencies if needed and starts the Vite dev server on port 3000.
.REQUIRES
    - Node.js 20+
    - Backend API running on port 8000
#>

param(
    [switch]$SkipPrompts
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   FRONTEND - PORT 3000" -ForegroundColor Cyan
Write-Host "============================================================"
Write-Host ""

# Resolve project root dynamically
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$frontendDir = "$ProjectRoot\frontend"
Set-Location $frontendDir
Write-Host "[INFO] Frontend Directory: $frontendDir" -ForegroundColor Yellow
Write-Host ""

# Check Node.js
Write-Host "[INFO] Checking Node.js..." -ForegroundColor Yellow
try {
    $nodeVersion = node --version
    Write-Host "[OK] Node.js: $nodeVersion" -ForegroundColor Green
} catch {
    Write-Error "Node.js not found. Install from https://nodejs.org"
    exit 1
}

# Check npm
try {
    $npmVersion = npm --version
    Write-Host "[OK] npm: $npmVersion" -ForegroundColor Green
} catch {
    Write-Error "npm not found."
    exit 1
}
Write-Host ""

# Install dependencies if node_modules missing
if (-not (Test-Path "node_modules")) {
    Write-Host "[INFO] Installing npm dependencies (first run)..." -ForegroundColor Yellow
    npm install
    if ($LASTEXITCODE -ne 0) {
        Write-Error "npm install failed."
        exit 1
    }
    Write-Host "[OK] Dependencies installed" -ForegroundColor Green
} else {
    Write-Host "[OK] Dependencies already installed" -ForegroundColor Green
}
Write-Host ""

# Verify backend API is reachable
Write-Host "[INFO] Verifying Backend API connectivity..." -ForegroundColor Yellow
$backendReady = $false
for ($i = 1; $i -le 30; $i++) {
    try {
        $response = Invoke-RestMethod -Uri "http://localhost:8000/health" -ErrorAction Stop -TimeoutSec 2
        if ($response.status -eq "healthy") {
            $backendReady = $true
            break
        }
    } catch { }
    Start-Sleep -Seconds 1
}

if ($backendReady) {
    Write-Host "[OK] Backend API reachable" -ForegroundColor Green
} else {
    Write-Warning "Backend API not responding. Frontend will start but WebSocket may fail."
}
Write-Host ""

# Start Frontend Dev Server
Write-Host "[INFO] Starting Vite dev server on http://localhost:3000..." -ForegroundColor Yellow
Write-Host "[INFO] Press Ctrl+C to stop" -ForegroundColor Yellow
Write-Host ""

npm run dev