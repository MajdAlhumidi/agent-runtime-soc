@echo off
setlocal
rem Use the project's existing Python and ordinary Git CLI, not PowerShell.
rem Keep telemetry preferences local to this process and its children.
set "POWERSHELL_TELEMETRY_OPTOUT=1"
set "DOTNET_CLI_TELEMETRY_OPTOUT=1"
if exist "%~dp0..\.venv\Scripts\python.exe" goto project_python
where.exe /q py.exe
if not errorlevel 1 goto launcher_python
where.exe /q python.exe
if errorlevel 1 (
    echo Python 3 is required. Install it using the project's setup instructions.
    exit /b 1
)
python.exe -I "%~dp0publish.py" %*
exit /b %ERRORLEVEL%

:project_python
"%~dp0..\.venv\Scripts\python.exe" -I "%~dp0publish.py" %*
exit /b %ERRORLEVEL%

:launcher_python
py.exe -3 -I "%~dp0publish.py" %*
exit /b %ERRORLEVEL%
