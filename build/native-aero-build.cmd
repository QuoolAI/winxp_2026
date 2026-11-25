@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem XP25 Aero: build packthem from the reference tree in the build VM's disposable
rem C:\nt copy, pack D:\theme\XP25Aero without signing (packthem -d; the host signs
rem with the XP25 key) and parse the packed style again (packthem -p). Every file
rem of the reference directories on the media must match C:\nt byte for byte first.
if "%~1"=="" exit /b 2
if /i not "%PROCESSOR_ARCHITECTURE%"=="x86" exit /b 2
if defined PROCESSOR_ARCHITEW6432 exit /b 2
set "XP25_AERO_OUT=%~f1"
if exist "%XP25_AERO_OUT%" exit /b 2
mkdir "%XP25_AERO_OUT%"
mkdir "%XP25_AERO_OUT%\temp"
echo XP25_AERO_STARTED > COM1
set "XP25_AERO_RESULT=0"
for /f "usebackq delims=" %%F in ("D:\originals.txt") do call :compare "%%F"
if not "%XP25_AERO_RESULT%"=="0" goto finish
call C:\nt\tools\razzle.cmd offline no_urt no_title temp %XP25_AERO_OUT%\temp binaries_dir %XP25_AERO_OUT%\binaries > "%XP25_AERO_OUT%\environment.log" 2>&1
if not defined NTMAKEENV goto noenv
call :build shell\themes\themeldr 1
call :build shell\themes\packthem 2
set "XP25_AERO_PACKTHEM=C:\nt\shell\themes\packthem\obj\i386\packthem.exe"
if not exist "%XP25_AERO_PACKTHEM%" set "XP25_AERO_RESULT=1"
if not "%XP25_AERO_RESULT%"=="0" goto finish
copy /y "%XP25_AERO_PACKTHEM%" "%XP25_AERO_OUT%\packthem.exe" > nul
echo XP25_AERO_PACKTHEM_BUILT > COM1
xcopy /e /i /q /r D:\theme "%XP25_AERO_OUT%\theme" > nul
attrib -r "%XP25_AERO_OUT%\theme\*" /s
pushd "%XP25_AERO_OUT%\theme\XP25Aero"
rem packthem takes the rest of its command line as the directory (a space before a
rem redirection would become part of it) and keeps quotes in -o; it prefixes -o with the
rem directory, so the output name is relative. Its exit code is not a verdict: the file is.
>"%XP25_AERO_OUT%\packthem.log" 2>&1 "%XP25_AERO_PACKTHEM%" -d -k -o XP25Aero.msstyles .
call :result XP25_AERO_PACK_EXIT
if exist XP25Aero.msstyles move /y XP25Aero.msstyles "%XP25_AERO_OUT%\XP25Aero.msstyles" > nul
xcopy /q /y *.rc "%XP25_AERO_OUT%\" > nul 2>&1
popd
type "%XP25_AERO_OUT%\packthem.log" > COM1
if not exist "%XP25_AERO_OUT%\XP25Aero.msstyles" set "XP25_AERO_RESULT=1"
if not "%XP25_AERO_RESULT%"=="0" goto finish
echo XP25_AERO_PACKED > COM1
>"%XP25_AERO_OUT%\parse.log" 2>&1 "%XP25_AERO_PACKTHEM%" -p %XP25_AERO_OUT%\XP25Aero.msstyles
call :result XP25_AERO_PARSE_EXIT
type "%XP25_AERO_OUT%\parse.log" > COM1
goto finish

:result
set "XP25_AERO_RC=%ERRORLEVEL%"
echo %~1=%XP25_AERO_RC% > COM1
if not "%XP25_AERO_RC%"=="0" set "XP25_AERO_RESULT=1"
exit /b 0

:compare
fc /b "D:\original\%~1" "C:\nt\%~1" > nul
if errorlevel 1 (
    set "XP25_AERO_RESULT=1"
    echo XP25_AERO_SOURCE_MISMATCH %~1 > COM1
)
exit /b 0

:build
pushd "C:\nt\%~1"
echo XP25_AERO_BUILDING %~2 %~1 > COM1
C:\nt\tools\x86\build.exe -cZ > "%XP25_AERO_OUT%\build-%~2.log" 2>&1
if errorlevel 1 set "XP25_AERO_RESULT=1"
findstr /l /c:"BUILD: nmake.exe failed" "%XP25_AERO_OUT%\build-%~2.log" >nul
if not errorlevel 1 set "XP25_AERO_RESULT=1"
for %%F in (build*.err) do if exist "%%F" if %%~zF GTR 0 set "XP25_AERO_RESULT=1"
for %%F in (build.log build.err build.wrn) do if exist "%%F" copy /y "%%F" "%XP25_AERO_OUT%\step%~2-%%F" >nul
popd
exit /b 0

:noenv
echo XP25_AERO_RAZZLE_FAILED > COM1
set "XP25_AERO_RESULT=1"

:finish
echo XP25_AERO_BUILD_EXIT=%XP25_AERO_RESULT% > COM1
exit /b %XP25_AERO_RESULT%
