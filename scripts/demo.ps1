param([ValidateRange(1024,65535)][int]$Port = 8765,[switch]$AutoApprove)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
if (-not $env:SOC_ADMIN_KEY) {
    $operatorKeyPath = Join-Path $projectRoot 'data\operator.key'
    if (-not (Test-Path -LiteralPath $operatorKeyPath)) { throw 'Start the local SOC first.' }
    $env:SOC_ADMIN_KEY = (Get-Content -LiteralPath $operatorKeyPath -Raw).Trim()
}
$demoArguments = @('-m','demo_agents.demo','--base-url',"http://127.0.0.1:$Port")
if ($AutoApprove) { $demoArguments += '--auto-approve-demo' }
& .\.venv\Scripts\python.exe @demoArguments
exit $LASTEXITCODE
