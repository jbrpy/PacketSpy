@echo off
setlocal
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
set "SRC=%~dp0reader"
set "OUT=%~dp0build\x64"
if not exist "%OUT%" mkdir "%OUT%"
call "%VCVARS%" >nul
if errorlevel 1 exit /b 1
pushd "%OUT%"
cl /nologo /O2 /MT /W3 /utf-8 "%SRC%\packetspy-reader.c" /Fe:packetspy-reader.exe /Fo:packetspy-reader.obj /link kernel32.lib
set EC=%ERRORLEVEL%
popd
exit /b %EC%