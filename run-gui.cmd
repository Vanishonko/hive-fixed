@echo off
setlocal

rem Double-click this to open the Rust client.
rem It sets the two backend values the client needs and starts the window.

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
echo   In the SECRET box on the left, paste this test server:
echo.
echo     hr9jd5lEMshc8yyCMPBwfqW-9WIiaLtlmYdfKr_D7pE
echo.
echo   It should show "Rust test server", a # general channel,
echo   and one verified message.
echo.

rem Redirect the child's std handles to nul: otherwise a shell that runs this
rem script waits on its pipe until the window closes.
start "" "%EXE%" >nul 2>nul <nul
exit /b 0
