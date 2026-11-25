@echo off
rem XP25 Aero: install the visual style, its .theme and wallpaper from the install CD (run as an
rem administrator). The system half (XP25's visual-style key in uxtheme.dll, Luna signed with it)
rem is made offline by build/package_aero_image.py; without it the style does not load.
rem Results are written to COM1 and C:\xp25\aero-setup.log. Theme selection stays with each user.
setlocal
set "SRC=%~dp0"
set "T=%SystemRoot%\Resources\Themes"
call :mark "XP25_AERO_SETUP_BEGIN"
if not exist "%T%\XP25Aero" mkdir "%T%\XP25Aero"
copy /y "%SRC%XP25Aero\XP25Aero.msstyles" "%T%\XP25Aero\XP25Aero.msstyles" > nul
call :mark "XP25_AERO_COPY_STYLE=%ERRORLEVEL%"
copy /y "%SRC%XP25 Aero.theme" "%T%\XP25 Aero.theme" > nul
call :mark "XP25_AERO_COPY_THEME=%ERRORLEVEL%"
copy /y "%SRC%XP25 Aero.bmp" "%SystemRoot%\Web\Wallpaper\XP25 Aero.bmp" > nul
call :mark "XP25_AERO_COPY_WALLPAPER=%ERRORLEVEL%"
attrib -r "%T%\XP25Aero\XP25Aero.msstyles"
attrib -r "%T%\XP25 Aero.theme"
attrib -r "%SystemRoot%\Web\Wallpaper\XP25 Aero.bmp"
"%SRC%aero_probe.exe" check "%T%\Luna\luna.msstyles"
"%SRC%aero_probe.exe" check "%T%\XP25Aero\XP25Aero.msstyles"
"%SRC%aero_probe.exe" enum
call :mark "XP25_AERO_SETUP_DONE"
if exist "%USERPROFILE%\Start Menu\Programs\Startup\XP25AeroSetup.cmd" del "%USERPROFILE%\Start Menu\Programs\Startup\XP25AeroSetup.cmd"
goto :eof

:mark
rem The XP25 Winlogon opens COM1 for each of its own records: retry a busy port.
for /l %%i in (1,1,15) do (
  (echo %~1 > COM1) 2> nul && (echo %~1 >> C:\xp25\aero-setup.log) && exit /b 0
  ping -n 2 127.0.0.1 > nul
)
echo %~1 >> C:\xp25\aero-setup.log
echo COM1 busy >> C:\xp25\aero-setup.log
exit /b 0
