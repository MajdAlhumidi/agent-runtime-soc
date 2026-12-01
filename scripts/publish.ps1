# Publish this repository through Git Credential Manager. Run -Connect once in
# the normal interactive Windows user session. No token is read or stored by
# this script; GCM owns the encrypted credential store and browser sign-in.
[CmdletBinding()]
param(
    [switch]$Connect,
    [switch]$VerifyOnly,
    [switch]$Check,
    [ValidateSet('Auto','wincredman','dpapi')][string]$Store = 'Auto'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$expectedOrigin = 'https://github.com/MajdAlhumidi/agent-runtime-soc.git'
$owner = 'MajdAlhumidi'
$savedEnv = @{}
foreach ($name in @('GCM_CREDENTIAL_STORE','GCM_DPAPI_STORE_PATH','GCM_INTERACTIVE','GIT_TERMINAL_PROMPT','GIT_SSL_NO_VERIFY')) {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

Push-Location -LiteralPath $root
try {
    $top = & git rev-parse --show-toplevel
    if ($LASTEXITCODE -ne 0 -or (Resolve-Path -LiteralPath $top).Path -ne $root) { throw 'Unexpected Git repository root.' }
    $origin = & git remote get-url origin
    $pushOrigin = & git remote get-url --push origin
    if ($origin -ne $expectedOrigin -or $pushOrigin -ne $expectedOrigin) { throw 'Origin must be the expected Agent Runtime SOC GitHub repository.' }
    $branch = & git branch --show-current
    if ($branch -ne 'main') { throw 'Switch to the main branch before publishing.' }
    $head = & git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'The local commit could not be resolved.' }
    & git credential-manager --version
    if ($LASTEXITCODE -ne 0) { throw 'Install or repair Git Credential Manager using the official Git for Windows installer.' }

    $configured = & git config --local --get credential.credentialStore
    $gitDir = (Resolve-Path -LiteralPath (& git rev-parse --absolute-git-dir)).Path
    if ($gitDir -ne (Join-Path $root '.git')) { throw 'Unexpected local Git metadata directory.' }
    $dpapiPath = Join-Path $gitDir 'gcm-dpapi'
    # Preserve an existing encrypted project store without reading, exporting,
    # moving, or deleting its contents. A new clone uses Git metadata storage.
    $oldPath = & git config --local --get credential.dpapiStorePath
    if ($oldPath -and (Test-Path -LiteralPath $oldPath)) {
        $resolvedOld = (Resolve-Path -LiteralPath $oldPath).Path
        $legacy = Join-Path $root 'data\git-credentials'
        if ($resolvedOld -eq $legacy) {
            & git check-ignore -q -- data/git-credentials
            if ($LASTEXITCODE -eq 0 -and -not (& git ls-files -- data/git-credentials)) { $dpapiPath = $resolvedOld }
        }
    }

    if ($Check) {
        Write-Host "Repository: $expectedOrigin"
        Write-Host "Local main: $head"
        Write-Host "Configured credential store: $configured"
        Write-Host 'Only Windows Credential Manager or DPAPI-protected storage will be used. TLS verification stays enabled.'
        return
    }
    $workingChanges = & git status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'Unable to verify the local working tree.' }
    if (-not $VerifyOnly -and $workingChanges) { throw 'Commit and review all intended changes first. This script never stages files.' }

    function Get-GitOptions([string]$Selected, [bool]$Interactive = $false) {
        $env:GCM_CREDENTIAL_STORE = if ($Selected) { $Selected } else { $null }
        $env:GCM_DPAPI_STORE_PATH = if ($Selected -eq 'dpapi') { $dpapiPath } else { $null }
        $env:GCM_INTERACTIVE = if ($Interactive) { 'Always' } else { 'Never' }
        $env:GIT_TERMINAL_PROMPT = '0'
        $env:GIT_SSL_NO_VERIFY = $null
        $options = @('-c','credential.helper=','-c',"credential.interactive=$($env:GCM_INTERACTIVE)",
            '-c','http.sslVerify=true','-c','http.https://github.com.sslVerify=true','-c',"credential.https://github.com.username=$owner")
        if ($Selected) { $options += @('-c','credential.helper=manager','-c',"credential.credentialStore=$Selected") }
        if ($Selected -eq 'dpapi') { $options += @('-c',"credential.dpapiStorePath=$dpapiPath") }
        return $options
    }

    function Read-RemoteMain([string]$Selected) {
        $options = @(Get-GitOptions $Selected)
        $rows = & git @options ls-remote --exit-code origin refs/heads/main 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        foreach ($row in @($rows)) {
            if ($row -match '^([0-9a-f]{40})\s+refs/heads/main$') { return $Matches[1] }
        }
        return $null
    }

    function Get-StoreStatus([string]$Selected) {
        # Enumerate account names only. Never use `git credential fill`, which
        # would expose the stored secret to the script or its output.
        $options = @(Get-GitOptions $Selected)
        $accounts = @(& git @options credential-manager github list 2>$null)
        if ($LASTEXITCODE -ne 0) { return 'Unavailable' }
        $ownerPattern = '(?i)(?<![a-z0-9-])' + [regex]::Escape($owner) + '(?![a-z0-9-])'
        if ($accounts -match $ownerPattern) { return 'AccountPresent' }
        return 'Accessible'
    }

    $candidates = if ($Store -ne 'Auto') { @($Store) } else { @(@($configured,'wincredman','dpapi') | Where-Object { $_ -in @('wincredman','dpapi') } | Select-Object -Unique) }
    if ($VerifyOnly -and $Connect) { throw 'Use -VerifyOnly or -Connect separately.' }
    if ($VerifyOnly) {
        $remoteHead = Read-RemoteMain ''
        if (-not $remoteHead) {
            foreach ($candidate in $candidates) {
                if ((Get-StoreStatus $candidate) -eq 'AccountPresent') {
                    $remoteHead = Read-RemoteMain $candidate
                    if ($remoteHead) { break }
                }
            }
        }
        if (-not $remoteHead) { throw 'Unable to read the expected remote main branch.' }
        Write-Host 'Remote read succeeded. This does not establish write authorization.'
        Write-Host "Local main : $head"
        Write-Host "Remote main: $remoteHead"
        Write-Host "Match: $($head -eq $remoteHead)"
        return
    }

    $selected = $null
    $accessible = $null
    foreach ($candidate in $candidates) {
        $status = Get-StoreStatus $candidate
        if ($status -ne 'Unavailable' -and -not $accessible) { $accessible = $candidate }
        if ($status -eq 'AccountPresent') { $selected = $candidate; break }
    }

    if (-not $accessible) { throw 'No supported protected credential store is accessible in this Windows session. Reconnect from the normal interactive Windows user session; no push was attempted.' }
    if ($Connect) {
        if (-not $selected) { $selected = $accessible }
        Write-Host 'Complete the official GitHub sign-in in your browser. Never paste a token into this script or chat.'
        $options = @(Get-GitOptions $selected $true)
        & git @options credential-manager github login --browser --username $owner --force
        if ($LASTEXITCODE -ne 0) { throw 'GitHub sign-in or protected credential storage failed. Run in your normal interactive Windows session.' }
        if ((Get-StoreStatus $selected) -ne 'AccountPresent') { throw 'The expected account could not be verified in the protected credential store after sign-in.' }
    }
    if (-not $selected) { throw 'No saved account for this repository owner was found. Run .\scripts\publish.cmd -Connect in the normal interactive Windows session.' }
    Write-Host "Found the expected account in $selected. Write authorization will be verified by the push."
    $options = @(Get-GitOptions $selected)
    & git @options push origin main
    if ($LASTEXITCODE -ne 0) { throw 'Push failed. Local commits are preserved; no force-push or history rewrite was attempted.' }
    $remoteHead = Read-RemoteMain $selected
    if ($remoteHead -ne $head) { throw 'Remote main does not match the local commit; verification is incomplete.' }

    # Save only non-secret repository settings after the push and SHA check.
    & git config --local credential.credentialStore $selected
    if ($LASTEXITCODE -ne 0) { throw 'Could not persist the repository credential-store setting.' }
    if ($selected -eq 'dpapi') {
        & git config --local credential.dpapiStorePath $dpapiPath
        if ($LASTEXITCODE -ne 0) { throw 'Could not persist the encrypted-store location.' }
    }
    & git config --local credential.https://github.com.username $owner
    if ($LASTEXITCODE -ne 0) { throw 'Could not persist the GitHub account hint.' }
    & git config --local http.sslVerify true
    if ($LASTEXITCODE -ne 0) { throw 'Could not persist TLS verification.' }
    & git config --local http.https://github.com.sslVerify true
    if ($LASTEXITCODE -ne 0) { throw 'Could not persist GitHub TLS verification.' }
    Write-Host "Published and verified GitHub main using $selected."
    Write-Host "Local main : $head"
    Write-Host "Remote main: $remoteHead"
    Write-Host "Match: $($head -eq $remoteHead)"
} finally {
    foreach ($name in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($name,$savedEnv[$name],'Process') }
    Pop-Location
}
