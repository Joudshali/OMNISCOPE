@echo off
cd /d "%~dp0"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\OMNISCOPE.lnk'); $s.TargetPath='%~dp0OMNISCOPE-App.bat'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0omniscope.ico,0'; $s.Save()"
echo OMNISCOPE icon is on your Desktop.
pause
