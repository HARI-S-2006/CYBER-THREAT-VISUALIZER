<# 
.SYNOPSIS
    Starts Docker infrastructure (Redis, Zookeeper, Kafka) for Cyber Threat Visualizer
.DESCRIPTION
    Launches docker-compose with Redis, Zookeeper, and Kafka services.
    Waits for all services to report healthy status.
.REQUIRES
    - Docker Desktop running
#>

param(
    [switch]$SkipPrompts
)

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   DOCKER INFRASTRUCTURE MONITOR" -ForegroundColor Cyan
Write-Host "============================================================"
Write-Host ""

# Resolve project root dynamically
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot
Write-Host "[INFO] Project Root: $ProjectRoot" -ForegroundColor Yellow
Write-Host ""

# Validate docker-compose.yml
Write-Host "[INFO] Validating docker-compose.yml..." -ForegroundColor Yellow
docker compose config --quiet
if ($LASTEXITCODE -ne 0) {
    Write-Error "docker-compose.yml validation failed."
    exit 1
}
Write-Host "[OK] docker-compose.yml valid" -ForegroundColor Green
Write-Host ""

# Clean up any existing project Docker resources first
Write-Host "[INFO] Resetting existing project Docker containers..." -ForegroundColor Yellow
docker compose down --remove-orphans
if ($LASTEXITCODE -eq 0) {
    Write-Host "[OK] Cleaned up" -ForegroundColor Green
} else {
    Write-Warning "docker compose down returned exit code $LASTEXITCODE"
}
Write-Host ""

# Start infrastructure
Write-Host "[INFO] Starting Docker infrastructure (Redis, Zookeeper, Kafka)..." -ForegroundColor Yellow
docker compose up -d redis zookeeper kafka
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to start Docker infrastructure."
    exit 1
}

Write-Host "[INFO] Waiting for infrastructure to become healthy..." -ForegroundColor Yellow

# Wait for infrastructure to be healthy (Redis, Zookeeper, Kafka)
$maxWait = 180
$elapsed = 0
$infraReady = $false

while ($elapsed -lt $maxWait -and -not $infraReady) {
    $containers = docker ps --filter "name=cyber-threat-" --format "{{.Names}} {{.Status}}"
    $allHealthy = $true
    $runningCount = 0
    
    if ($containers) {
        foreach ($line in $containers) {
            $runningCount++
            if ($line -notlike "*healthy*") {
                $allHealthy = $false
                break
            }
        }
    }
    
    if ($allHealthy -and $runningCount -ge 3) {
        $infraReady = $true
    }
    
    if (-not $infraReady) {
        Write-Host "  Waiting for infrastructure health checks... ($elapsed/${maxWait}s) - $runningCount/3 containers running" -ForegroundColor Yellow
        Start-Sleep -Seconds 5
        $elapsed += 5
    }
}

if ($infraReady) {
    Write-Host "[OK] Infrastructure is healthy!" -ForegroundColor Green
} else {
    Write-Warning "Infrastructure health check timeout. Showing container status:"
    docker ps --filter "name=cyber-threat-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    Write-Warning "Continuing anyway..."
}
Write-Host ""

# Verify Redis connectivity
Write-Host "[INFO] Verifying Redis connectivity..." -ForegroundColor Yellow
$redisTest = docker exec cyber-threat-redis redis-cli ping 2>&1
if ($redisTest -eq "PONG") {
    Write-Host "[OK] Redis PONG received" -ForegroundColor Green
} else {
    Write-Warning "Redis ping failed: $redisTest"
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   INFRASTRUCTURE RUNNING" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Services:" -ForegroundColor Cyan
Write-Host "  Redis:    localhost:6379" -ForegroundColor White
Write-Host "  Zookeeper: localhost:2181" -ForegroundColor White
Write-Host "  Kafka:    localhost:9092" -ForegroundColor White
Write-Host ""
Write-Host "This window will stay open. Press Ctrl+C to stop infrastructure." -ForegroundColor Yellow
Write-Host ""

# Keep window open and show logs
docker compose logs -f redis zookeeper kafka