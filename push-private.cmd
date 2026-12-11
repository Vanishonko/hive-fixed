@echo off
setlocal

rem Push the clean Hive Lite snapshot to a NEW PRIVATE repository.
rem
rem   1. Create an empty PRIVATE repo on GitHub (no README, no .gitignore).
rem   2. Run:  push-private.cmd https://github.com/<you>/<repo>.git
rem
rem The snapshot in .snapshot\ already has every secret scrubbed: the live project
rem reference, the publishable key, server secrets, test account names, passwords,
rem recovery codes and uids are all placeholders.

if "%~1"=="" (
  echo.
  echo   usage: push-private.cmd ^<git remote url^>
  echo   example: push-private.cmd https://github.com/you/hive-lite.git
  echo.
  exit /b 1
)

set SNAP=%~dp0.snapshot

if not exist "%SNAP%\.git" (
  echo.
  echo   .snapshot\.git is missing. Re-create it from the bundle:
  echo     git clone hive-lite-private.bundle .snapshot
  echo.
  exit /b 1
)

pushd "%SNAP%"

git remote remove private 2>nul
git remote add private %~1

echo.
echo   pushing to %~1 ...
git -c http.sslBackend=openssl push -u private main

if errorlevel 1 (
  echo.
  echo   push failed. If the remote already has commits, this snapshot is a single
  echo   fresh commit - push with --force only if you are certain the repo is empty.
  popd
  exit /b 1
)

popd
echo.
echo   done. The private repository now holds the full snapshot.
echo.
endlocal
