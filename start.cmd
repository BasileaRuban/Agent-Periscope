@echo off
rem Starts Agent Periscope. Installs uv first if it is missing. uv then downloads Python by itself.
setlocal
title Agent Periscope
cd /d "%~dp0"

if not exist "pyproject.toml" (
  echo Please extract the whole ZIP file first, then open start.cmd from the extracted folder.
  goto failed
)

set "PATH=%PATH%;%LOCALAPPDATA%\Microsoft\WinGet\Links;%LOCALAPPDATA%\Microsoft\WinGet\Packages\astral-sh.uv_Microsoft.Winget.Source_8wekyb3d8bbwe;%USERPROFILE%\.local\bin"
where uv >nul 2>nul
if not errorlevel 1 goto run

echo uv is needed to run Agent Periscope and was not found. Installing it with Windows Package Manager...
where winget >nul 2>nul
if errorlevel 1 (
  echo Windows Package Manager is not available on this computer.
  echo Install uv from https://docs.astral.sh/uv/ and open start.cmd again.
  goto failed
)
winget install --id astral-sh.uv --exact --source winget --accept-source-agreements --accept-package-agreements
where uv >nul 2>nul
if errorlevel 1 (
  echo uv is not available yet. If it was installed just now, close this window and open start.cmd again.
  goto failed
)

:run
echo Starting. The first start downloads what is needed and can take a minute.
uv run periscope %*
if errorlevel 1 goto failed
exit /b 0

:failed
echo.
pause
exit /b 1
