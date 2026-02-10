@echo off
echo ========================================
echo WMSN Authentication Protocol - Setup
echo B.Tech Thesis Project
echo ========================================
echo.

echo Installing Backend Dependencies...
cd web\backend
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo ERROR: Failed to install backend dependencies
    pause
    exit /b 1
)

echo.
echo Installing Frontend Dependencies...
cd ..\frontend
call npm install
if %errorlevel% neq 0 (
    echo ERROR: Failed to install frontend dependencies
    pause
    exit /b 1
)

cd ..\..

echo.
echo ========================================
echo Setup Complete!
echo ========================================
echo.
echo To run the application:
echo   1. Run: start_backend.bat
echo   2. Run: start_frontend.bat
echo.
pause
