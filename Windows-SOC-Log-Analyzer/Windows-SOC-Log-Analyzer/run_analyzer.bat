@echo off
title Windows SOC Log Analyzer
cd /d "%~dp0"
echo Starting Windows SOC Log Analyzer...
echo.
python main.py
if errorlevel 1 (
    echo.
    echo If Python was not found, try installing Python or using "py main.py".
)
echo.
pause
