@echo off
title Lumix S1II (DC-S1M2) - NR0 Unlocker + Always-On Card Loader
cd /d "%~dp0"

:menu
cls
echo ====================================================================
echo   Lumix S1II (DC-S1M2, FW 0131) - 0%% NR ^& 0%% Sharpening Toolkit
echo ====================================================================
python s1m2_nr0_unlocker.py detect
echo.
echo   --- Volatile RAM Toggles (Zero Flash - Battery Pull = Stock) ---
echo   [R] Refresh / Re-Detect Live Camera Status Now
echo   [1] Show Detailed 21-Instruction Breakdown (Read-Only)
echo   [2] Turn CORE PR0 OFF  - 11 Verified Sites (Badge: PR0 1.3)
echo   [3] Turn R2Y OFF       - 0%% Sharpening + 0%% 2D NR (Keep Stock 3DNR ON)
echo   [4] Turn Sharp OFF     - 0%% Sharpening Only (Keep Stock 2D + 3D NR ON)
echo   [B] Turn DEEP PR0+ OFF - 17 Sites: Core + SPNR + Chroma + Skin (RAM Test)
echo   [C] Turn FULL RAW OFF  - 21 Sites: Deep + Bayer B2B ELF (RAM Test)
echo   [5] Restore 100%% Factory Stock (Turn ALL 21 Sites Back ON)
echo.
echo   [W] Launch Guided Web App (Recommended)
echo.
echo   --- Always-On SD / CFexpress Card Loader (S1II FW 0131 PB1) ---
echo   [6] Build SD/CFexpress Card Files (sd_card_profiles\*)
echo   [7] Stage 1: Volatile RAM Test of Card Loader (Zero Flash)
echo   [8] Enable Temporary Console (RAM-Only word 9340=1)
echo   [9] Stage 2: Read-Only PB1 Flash Safety Check
echo   [A] Stage 3: Install Always-On Card Loader (1-Time PB1 Flash)
echo   [U] Uninstall Always-On Card Loader (Restore 100%% Stock PB1)
echo   [Q] Quit
echo ====================================================================
set "choice="
set /p choice="Select an option [W, R, 1-9, A, B, C, U, Q]: "

if /i "%choice%"=="" goto menu
if /i "%choice%"=="R" goto menu
if /i "%choice%"=="1" (
    echo.
    python s1m2_nr0_unlocker.py status --profile allmax
    echo.
    pause
    goto menu
)
if /i "%choice%"=="2" (
    python s1m2_nr0_unlocker.py install --profile allmax
    echo.
    pause
    goto menu
)
if /i "%choice%"=="3" (
    python s1m2_nr0_unlocker.py install --profile r2y
    echo.
    pause
    goto menu
)
if /i "%choice%"=="4" (
    python s1m2_nr0_unlocker.py install --profile sharp
    echo.
    pause
    goto menu
)
if /i "%choice%"=="B" (
    python s1m2_nr0_unlocker.py install --profile deep
    echo.
    pause
    goto menu
)
if /i "%choice%"=="C" (
    python s1m2_nr0_unlocker.py install --profile fullraw
    echo.
    pause
    goto menu
)
if /i "%choice%"=="5" (
    python s1m2_nr0_unlocker.py uninstall --profile allmax
    echo.
    pause
    goto menu
)
if /i "%choice%"=="6" (
    echo.
    python s1m2_card_builder.py build
    echo.
    pause
    goto menu
)
if /i "%choice%"=="7" (
    echo.
    python s1m2_loader_tool.py test-ram
    echo.
    pause
    goto menu
)
if /i "%choice%"=="8" (
    echo.
    python s1m2_loader_tool.py enable-console
    echo.
    pause
    goto menu
)
if /i "%choice%"=="9" (
    echo.
    python s1m2_loader_tool.py flash-readcheck
    echo.
    pause
    goto menu
)
if /i "%choice%"=="A" (
    echo.
    python s1m2_loader_tool.py install-always-on
    echo.
    pause
    goto menu
)
if /i "%choice%"=="U" (
    echo.
    python s1m2_loader_tool.py uninstall-always-on
    echo.
    pause
    goto menu
)
if /i "%choice%"=="W" (
    if exist Start_Loader_App.bat (
        start "" Start_Loader_App.bat
    ) else (
        start "" Start_WebUSB_App.bat
    )
    goto menu
)
if /i "%choice%"=="Q" exit /b 0
goto menu
