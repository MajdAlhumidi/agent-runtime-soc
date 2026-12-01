@echo off
setlocal
rem Set Microsoft telemetry preferences before the child PowerShell starts.
rem Keep these settings local to this publishing process and its children.
set "POWERSHELL_TELEMETRY_OPTOUT=1"
set "DOTNET_CLI_TELEMETRY_OPTOUT=1"
where.exe /q pwsh.exe
if not errorlevel 1 (
    pwsh.exe -NoLogo -NoProfile -File "%~dp0publish.ps1" %*
) else (
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -File "%~dp0publish.ps1" %*
)
exit /b %ERRORLEVEL%
