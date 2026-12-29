@echo off
cd /d "%~dp0"
if not exist "%~dp0.venv310\Scripts\pythonw.exe" (echo OMNISCOPE is not set up yet. Run setup.bat first. & pause & exit /b 1)
start "" "%~dp0.venv310\Scripts\pythonw.exe" "%~dp0omniscope_app.py"
