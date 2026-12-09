@echo off
REM Runs deploy.sh (the CatPhish backend deploy) via Git's bash.exe.
REM Double-click this file to run it. A window will open, run the
REM ~10 minute deploy, and stay open at the end so you can read the result.

cd /d "%~dp0"

if not exist "C:\Program Files\Git\bin\bash.exe" (
    echo Could not find bash.exe at "C:\Program Files\Git\bin\bash.exe"
    echo Run "where.exe bash" in PowerShell and tell Claude the path it prints.
    pause
    exit /b 1
)

echo Running deploy.sh from %cd%
echo.

"C:\Program Files\Git\bin\bash.exe" deploy.sh

echo.
echo ==== deploy.sh finished with exit code %ERRORLEVEL% ====
pause
