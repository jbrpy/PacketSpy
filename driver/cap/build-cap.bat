@echo off
setlocal

rem ============================================================
rem  PacketSpyCap (NDIS LWF) - command-line build with WDK
rem  Linear flow; "Program Files (x86)" parentheses break nested
rem  FOR/IF blocks in cmd.exe, so keep this branch-free.
rem ============================================================

set "KIT=C:\Program Files (x86)\Windows Kits\10"
set "VER=10.0.26100.0"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
set "SRC=%~dp0src"
set "OUT=%~dp0build\x64"

if not exist "%KIT%\Include\%VER%\km\ndis.h" goto :noheaders
if not exist "%VCVARS%" goto :novcvars
if not exist "%OUT%" mkdir "%OUT%"

echo [cap-build] WDK %VER%
call "%VCVARS%" >nul
if errorlevel 1 goto :vcvarsfail

set "KMINC=%KIT%\Include\%VER%\km"
set "KMSHARED=%KIT%\Include\%VER%\shared"
set "KMLIB=%KIT%\Lib\%VER%\km\x64"

pushd "%OUT%"
echo [cap-build] compiling ...
cl /nologo /c /kernel /utf-8 /O2 /W3 /GS- ^
   /D _AMD64_ /D AMD64 /D _WIN64 /D NDEBUG ^
   /D NDIS_WDM=1 /D NDISLWF=1 /D NDIS630=1 ^
   /I"%KMINC%" /I"%KMSHARED%" /I"%SRC%" /Zp8 ^
   "%SRC%\filter.c" "%SRC%\device.c" "%SRC%\flt_dbg.c" "%SRC%\precompsrc.c" "%SRC%\ps_capture.c"
if errorlevel 1 goto :compilefail

echo [cap-build] linking packetspycap.sys ...
link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /MACHINE:X64 ^
     /ENTRY:DriverEntry /NODEFAULTLIB ^
     /OUT:packetspycap.sys ^
     filter.obj device.obj flt_dbg.obj precompsrc.obj ps_capture.obj ^
     /LIBPATH:"%KMLIB%" ndis.lib ntoskrnl.lib bufferoverflowfastfailk.lib
if errorlevel 1 goto :linkfail
popd

echo [cap-build] OK -^> "%OUT%\packetspycap.sys"
exit /b 0

:noheaders
echo [cap-build] ERROR: ndis.h not found under %KIT%\Include\%VER%\km
exit /b 1
:novcvars
echo [cap-build] ERROR: vcvars64 not found: %VCVARS%
exit /b 1
:vcvarsfail
echo [cap-build] ERROR: vcvars64 failed
exit /b 1
:compilefail
popd
echo [cap-build] ERROR: compile failed
exit /b 1
:linkfail
popd
echo [cap-build] ERROR: link failed
exit /b 1
