@echo off
chcp 65001 > nul
set PYTHONIOENCODING=utf-8
if "%~1"=="" (
  echo Drag and drop a .txt file onto this file.
  pause
  exit /b
)
python "%~dp0masker.py" restore "%~1"
echo.
pause
