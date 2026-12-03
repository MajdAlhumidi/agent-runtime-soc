param([ValidateRange(1024,65535)][int]$Port = 8765)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
if (-not (Test-Path -LiteralPath '.venv\Scripts\python.exe')) { throw 'Run scripts\setup.ps1 first.' }
if (-not (Test-Path -LiteralPath 'frontend\dist\index.html')) { throw 'Build the dashboard with scripts\setup.ps1 first.' }
New-Item -ItemType Directory -Force -Path 'data' | Out-Null
$operatorKeyPath = Join-Path $projectRoot 'data\operator.key'
if (-not $env:SOC_ADMIN_KEY) {
    if (-not (Test-Path -LiteralPath $operatorKeyPath)) {
        $generatedKey = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
        if ($LASTEXITCODE -ne 0 -or $generatedKey.Length -lt 32) { throw 'Could not generate local operator key.' }
        Set-Content -LiteralPath $operatorKeyPath -Value $generatedKey -NoNewline -Encoding ascii
        Remove-Variable generatedKey
    }
    $env:SOC_ADMIN_KEY = (Get-Content -LiteralPath $operatorKeyPath -Raw).Trim()
    Write-Host "Operator key is stored locally at $operatorKeyPath."
}
if (-not $env:SOC_DB_PATH) { $env:SOC_DB_PATH = Join-Path $projectRoot 'data\soc.sqlite3' }
if (-not $env:SOC_DEPLOYMENT_MODE) { $env:SOC_DEPLOYMENT_MODE = 'local' }
if (-not $env:SOC_ENABLE_EXTERNAL_LLM) { $env:SOC_ENABLE_EXTERNAL_LLM = '0' }
if (-not $env:SOC_ENABLE_EXTERNAL_ANALYST) { $env:SOC_ENABLE_EXTERNAL_ANALYST = '0' }
Write-Host "Agent Runtime SOC: http://127.0.0.1:$Port/"
& .\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port $Port --no-access-log
exit $LASTEXITCODE
