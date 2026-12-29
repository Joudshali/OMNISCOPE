@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3.11 setup.py %* || py -3.10 setup.py %* || py -3 setup.py %*) else (python setup.py %*)
echo.
echo Setup finished. Log: setup.log
pause
