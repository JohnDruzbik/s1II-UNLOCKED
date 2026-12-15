@echo off
title Lumix S1II (DC-S1M2, FW 1.3 / 0131) - RAW Lite Card Loader v3
cd /d "%~dp0"

python --version >nul 2>&1
if errorlevel 1 (
    echo ====================================================================
    echo   Python 3.10+ is required to run the local S1II bridge.
    echo   Download Python from: https://www.python.org/downloads/
    echo   During install, check "Add Python to PATH".
    echo ====================================================================
    pause
    exit /b 1
)

echo ====================================================================
echo   Lumix S1II (DC-S1M2, FW 1.3 / 0131) - RAW Lite Loader Web App
echo   Opening http://127.0.0.1:8765/ in your browser...
echo   Keep this window open while connected; close it when finished.
echo ====================================================================
start "" "http://127.0.0.1:8765/"
python s1m2_web_app.py
