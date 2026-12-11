@echo off
setlocal

rem Double-click this to open Hive Light.

set HIVE_SUPABASE_URL=https://kkdoytehcvnjefuibvdj.supabase.co
set HIVE_SUPABASE_KEY=sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_

set EXE=%~dp0clients\rust\target\release\hivelight.exe

if not exist "%EXE%" (
  echo.
  echo   hivelight.exe is missing. Build it first:
  echo.
  echo     cd clients\rust
  echo     cargo build -p hive-gui --release
  echo.
  pause
  exit /b 1
)

echo.
echo   Opening Hive Light.
echo.
echo   Create a server with a name, or paste an invite / server secret.
echo   Settings (top right) renames the server and adds channels.
echo.

start "" "%EXE%" >nul 2>nul <nul
exit /b 0
