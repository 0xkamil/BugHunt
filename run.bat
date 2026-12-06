@echo off
cd /d %~dp0
setlocal

:menu
cls
echo ================================================
echo   Bug Hunting Workbench - Launcher
echo ================================================
echo.
echo   1. Launch dashboard (starts the web UI, opens your browser)
echo   2. Install/upgrade dependencies (flask, playwright)
echo   0. Exit
echo.
set /p choice="Choose an option: "

if "%choice%"=="1" goto dashboard
if "%choice%"=="2" goto deps
if "%choice%"=="0" goto end
echo Invalid option.
pause
goto menu

:dashboard
start "dashboard.py" cmd /k python dashboard.py
timeout /t 2 >nul
start http://127.0.0.1:5000
goto done

:deps
pip install -r requirements.txt
call install_playwright.bat
goto done

:done
echo.
pause
goto menu

:end
endlocal
