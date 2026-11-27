@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Native NT 5.1 x86 VGA miniport: control then one palette-compatibility patch.
if "%~1"=="" exit /b 2
if /i not "%PROCESSOR_ARCHITECTURE%"=="x86" exit /b 2
if defined PROCESSOR_ARCHITEW6432 exit /b 2
set "XP25_VIDEO_OUT=%~f1"
if exist "%XP25_VIDEO_OUT%" exit /b 2
mkdir "%XP25_VIDEO_OUT%"
mkdir "%XP25_VIDEO_OUT%\temp"
echo XP25_VIDEO_STARTED > COM1
set "XP25_VIDEO_RESULT=0"
for /f "usebackq delims=" %%F in ("D:\originals.txt") do call :compare "%%F"
if not "%XP25_VIDEO_RESULT%"=="0" goto finish
call C:\nt\tools\razzle.cmd offline no_urt no_title temp %XP25_VIDEO_OUT%\temp binaries_dir %XP25_VIDEO_OUT%\binaries > "%XP25_VIDEO_OUT%\environment.log" 2>&1
if not defined NTMAKEENV set "XP25_VIDEO_RESULT=1"
if not "%XP25_VIDEO_RESULT%"=="0" goto finish
call :build control
if not "%XP25_VIDEO_RESULT%"=="0" goto finish
for /f "usebackq delims=" %%F in ("D:\files.txt") do call :install "%%F"
if not "%XP25_VIDEO_RESULT%"=="0" goto finish
call :build candidate
goto finish
:compare
fc /b "D:\original\%~1" "C:\nt\%~1" > nul
if errorlevel 1 (
  set "XP25_VIDEO_RESULT=1"
  echo XP25_VIDEO_SOURCE_MISMATCH %~1 > COM1
)
exit /b 0
:install
copy /y "D:\patched\%~1" "C:\nt\%~1" > nul
if errorlevel 1 set "XP25_VIDEO_RESULT=1"
fc /b "D:\patched\%~1" "C:\nt\%~1" > nul
if errorlevel 1 set "XP25_VIDEO_RESULT=1"
exit /b 0
:build
mkdir "%XP25_VIDEO_OUT%\%~1"
pushd C:\nt\drivers\video\ms\vga\mini
echo XP25_VIDEO_BUILDING %~1 > COM1
C:\nt\tools\x86\build.exe -cZ > "%XP25_VIDEO_OUT%\%~1\native.log" 2>&1
if errorlevel 1 set "XP25_VIDEO_RESULT=1"
findstr /l /c:"BUILD: nmake.exe failed" "%XP25_VIDEO_OUT%\%~1\native.log" >nul
if not errorlevel 1 set "XP25_VIDEO_RESULT=1"
for %%F in (build*.err) do if exist "%%F" if %%~zF GTR 0 set "XP25_VIDEO_RESULT=1"
for %%F in (build.log build.err build.wrn) do if exist "%%F" copy /y "%%F" "%XP25_VIDEO_OUT%\%~1\%%F" > nul
if not exist obj\i386\vga.sys set "XP25_VIDEO_RESULT=1"
if not exist obj\i386\vga.pdb set "XP25_VIDEO_RESULT=1"
for %%F in (vga.sys vga.pdb) do if exist obj\i386\%%F copy /y obj\i386\%%F "%XP25_VIDEO_OUT%\%~1\%%F" > nul
type "%XP25_VIDEO_OUT%\%~1\native.log" > COM1
popd
exit /b 0
:finish
echo XP25_VIDEO_BUILD_EXIT=%XP25_VIDEO_RESULT% > COM1
exit /b %XP25_VIDEO_RESULT%
