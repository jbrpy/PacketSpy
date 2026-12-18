@echo off
setlocal

rem ============================================================
rem  PacketSpyMin - command-line WDM build (no WDK VSIX needed)
rem  Linear flow on purpose: "Program Files (x86)" parentheses
rem  break nested FOR/IF blocks in cmd.exe.
rem ============================================================

set "KIT=C:\Program Files (x86)\Windows Kits\10"
set "VER=10.0.26100.0"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
set "OUT=%~dp0build\x64"

if not exist "%KIT%\Include\%VER%\km\ntddk.h" goto :noheaders
if not exist "%VCVARS%" goto :novcvars
if not exist "%OUT%" mkdir "%OUT%"

echo [build] WDK %VER%
echo [build] calling vcvars64 ...
call "%VCVARS%" >nul
if errorlevel 1 goto :vcvarsfail

set "KMINC=%KIT%\Include\%VER%\km"
set "KMSHARED=%KIT%\Include\%VER%\shared"
set "KMLIB=%KIT%\Lib\%VER%\km\x64"

echo [build] compiling ...
cl /nologo /c /kernel /utf-8 /O2 /W3 /GS- /D _AMD64_ /D AMD64 /D _WIN64 /D NDEBUG /I"%KMINC%" /I"%KMSHARED%" /Zp8 /Fo"%OUT%\PacketSpyMin.obj" "%~dp0min\PacketSpyMin.c"
if errorlevel 1 goto :compilefail

echo [build] linking ...
link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /MACHINE:X64 /ENTRY:DriverEntry /NODEFAULTLIB /OUT:"%OUT%\PacketSpyMin.sys" "%OUT%\PacketSpyMin.obj" /LIBPATH:"%KMLIB%" ntoskrnl.lib
if errorlevel 1 goto :linkfail

echo [build] OK -^> "%OUT%\PacketSpyMin.sys"
exit /b 0

:noheaders
echo [build] ERROR: kernel headers not found: %KIT%\Include\%VER%\km
exit /b 1
:novcvars
echo [build] ERROR: vcvars64 not found: %VCVARS%
exit /b 1
:vcvarsfail
echo [build] ERROR: vcvars64 failed
exit /b 1
:compilefail
echo [build] ERROR: compile failed
exit /b 1
:linkfail
echo [build] ERROR: link failed
exit /b 1
