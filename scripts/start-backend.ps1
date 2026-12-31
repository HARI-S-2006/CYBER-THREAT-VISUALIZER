<# 
.SYNOPSIS
    Starts Backend API (FastAPI + ML) for Cyber Threat Visualizer
.DESCRIPTION
    Sets up Python virtual environment, installs dependencies, trains ML model if needed,
    and starts the FastAPI server on port 8000.
.REQUIRES
    - Python 3.11+
    - Redis running on localhost:6379
#>

param(
    [switch]$SkipPrompts
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   BACKEND API - PORT 8000" -ForegroundColor Cyan
Write-Host "============================================================"
Write-Host ""

# Resolve project root dynamically
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot
Write-Host "[INFO] Project Root: $ProjectRoot" -ForegroundColor Yellow
Write-Host ""

# Check Python
Write-Host "[INFO] Checking Python..." -ForegroundColor Yellow
$pythonPath = "$ProjectRoot\backend\.venv\Scripts\python.exe"
if (-not (Test-Path $pythonPath)) {
    Write-Host "[INFO] Creating Python virtual environment..." -ForegroundColor Yellow
    python -m venv backend\.venv
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to create virtual environment. Ensure Python 3.11+ is installed."
        exit 1
    }
    Write-Host "[OK] Virtual environment created" -ForegroundColor Green
}

$pyVersion = & $pythonPath --version
Write-Host "[OK] Python: $pyVersion" -ForegroundColor Green
Write-Host ""

# Install/upgrade dependencies
Write-Host "[INFO] Installing Python dependencies..." -ForegroundColor Yellow
$pipPath = "$ProjectRoot\backend\.venv\Scripts\pip.exe"
& $pipPath install --upgrade pip -q
& $pipPath install -r backend\requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to install dependencies."
    exit 1
}
Write-Host "[OK] Dependencies installed" -ForegroundColor Green
Write-Host ""

# Train ML model if not exists
Write-Host "[INFO] Checking ML model..." -ForegroundColor Yellow
$modelPath = "$ProjectRoot\ml\models\anomaly_detector.pkl"
if (-not (Test-Path $modelPath)) {
    Write-Host "[INFO] Training ML model (first run)..." -ForegroundColor Yellow
    $env:PYTHONPATH = $ProjectRoot
    & $pythonPath -c "
import sys
sys.path.insert(0, r'$ProjectRoot')
from backend.ml.model import AnomalyDetector, ModelConfig, generate_synthetic_data
from pathlib import Path

detector = AnomalyDetector(ModelConfig())
X, y = generate_synthetic_data(5000, 0.05)
detector.fit(X)
Path('ml/models').mkdir(parents=True, exist_ok=True)
detector.save(r'$modelPath')
print('Model trained and saved')
"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to train ML model."
        exit 1
    }
    Write-Host "[OK] ML model trained and saved" -ForegroundColor Green
} else {
    Write-Host "[OK] ML model file found at $modelPath" -ForegroundColor Green
}
Write-Host "[INFO] Verifying ML model load and inference..." -ForegroundColor Yellow
$env:PYTHONPATH = $ProjectRoot
$modelVerify = & $pythonPath -c @"
import sys
sys.path.insert(0, r'$ProjectRoot')
from backend.ml.model import AnomalyDetector
d = AnomalyDetector.load(r'$modelPath')
assert d.is_fitted, 'Model is not fitted'
is_a, score, det = d.predict_single({'src_ip': '127.0.0.1', 'dst_ip': '127.0.0.1', 'packet_rate': 10})
mtype = d.get_stats()['model_type']
print(f'MODEL_READY: type={mtype}, threshold={d.threshold:.4f}, sample_score={score:.4f}')
"@
if ($LASTEXITCODE -ne 0 -or $modelVerify -notmatch "MODEL_READY") {
    Write-Warning "Existing ML model failed to load (likely scikit-learn version mismatch). Retraining..."
    $modelVerify = & $pythonPath -c @"
import sys
from pathlib import Path
sys.path.insert(0, r'$ProjectRoot')
from backend.ml.model import AnomalyDetector, ModelConfig, generate_synthetic_data
detector = AnomalyDetector(ModelConfig())
X, _ = generate_synthetic_data(5000, 0.05)
detector.fit(X)
Path(r'$modelPath').parent.mkdir(parents=True, exist_ok=True)
detector.save(r'$modelPath')
d = AnomalyDetector.load(r'$modelPath')
assert d.is_fitted, 'Retrained model is not fitted'
is_a, score, det = d.predict_single({'src_ip': '127.0.0.1', 'dst_ip': '127.0.0.1', 'packet_rate': 10})
mtype = d.get_stats()['model_type']
print(f'MODEL_READY: type={mtype}, threshold={d.threshold:.4f}, sample_score={score:.4f}')
"@
    if ($LASTEXITCODE -ne 0 -or $modelVerify -notmatch "MODEL_READY") {
        Write-Error "ML model verification failed after retraining: $modelVerify"
        exit 1
    }
}
Write-Host "[OK] $modelVerify" -ForegroundColor Green
Write-Host ""

# Verify Redis connectivity before starting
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

# Check if port 8000 is already occupied before starting Uvicorn
Write-Host "[INFO] Checking port 8000 availability..." -ForegroundColor Yellow
$existingListeners = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
if ($existingListeners) {
    $ownerIds = $existingListeners | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($ownerId in $ownerIds) {
        $ownerProc = Get-CimInstance Win32_Process -Filter "ProcessId = $ownerId" -ErrorAction SilentlyContinue
        $ownerCmd = if ($ownerProc) { $ownerProc.CommandLine } else { "unknown" }
        $ownerName = if ($ownerProc) { $ownerProc.Name } else { "unknown" }
        Write-Warning "Port 8000 is already in use by PID $ownerId ($ownerName): $ownerCmd"
    }
    Write-Error "Cannot start Backend API because port 8000 is already occupied. Stop the conflicting process (or run .\scripts\stop-all.ps1 for a stale project server) and retry."
    exit 1
}
Write-Host "[OK] Port 8000 is free" -ForegroundColor Green
Write-Host ""

# Start Backend API (bound to 127.0.0.1 for local Windows stability)
Write-Host "[INFO] Starting Backend API on http://127.0.0.1:8000..." -ForegroundColor Yellow
$env:PYTHONPATH = $ProjectRoot
& $pythonPath -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000