@echo off
setlocal
set "ELECTRON_RUN_AS_NODE=1"
set "AUTOREVERSE_RESOURCES_PATH=%~dp0resources"
"%~dp0AutoReverse.exe" "%~dp0resources\app.asar\dist-electron\cli\index.js" %*
exit /b %ERRORLEVEL%
