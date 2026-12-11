@echo off
setlocal

rem Double-click this to open the Rust client.

set HIVE_SUPABASE_URL=https://kkdoytehcvnjefuibvdj.supabase.co
set HIVE_SUPABASE_KEY=sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_

set EXE=%~dp0clients\rust\target\release\hive-gui.exe

if not exist "%EXE%" (
  echo.
  echo   hive-gui.exe is missing. Build it first:
  echo.
  echo     cd clients\rust
  echo     cargo build -p hive-gui --release
  echo.
  pause
  exit /b 1
)

echo.
echo   Opening Hive.
echo.
echo   Two things to try:
echo.
echo   1) CREATE A SERVER  - type a name, press Create. It makes a new
echo      server and a #general channel, and shows the invite secret.
echo.
echo   2) OPEN THIS TEST SERVER - paste this into the invite box:
echo.
echo        adLMcQ8bIts1AGs9J-DDI_usghfCrNHYS5aNlnT2IKU
echo.
echo      It should show "Rust test server" with one verified message.
echo.
echo   Settings (top right) renames the server and adds channels.
echo.

start "" "%EXE%" >nul 2>nul <nul
exit /b 0
