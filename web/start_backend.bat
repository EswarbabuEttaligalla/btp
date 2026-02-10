@echo off
echo ========================================
echo Starting Backend Server (Flask API)
echo ========================================
echo.
echo Server will start at: http://localhost:5000
echo Press Ctrl+C to stop
echo.

cd web\backend
python app.py
