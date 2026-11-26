@echo off
rem XP25 Aero: remove the style, its .theme and wallpaper (run as an administrator). The current
rem user is first switched to Luna if XP25 Aero is active; other users who chose XP25 Aero get
rem Windows Classic at their next logon, because the style file is gone. XP25's key in
rem uxtheme.dll and Luna's XP25 signature stay (Luna keeps working); restoring the original
rem files is an offline step (build/package_aero_image.py records them).
setlocal
set "SRC=%~dp0"
set "T=%SystemRoot%\Resources\Themes"
"%SRC%aero_probe.exe" current
"%SRC%aero_probe.exe" apply "%T%\Luna\luna.msstyles" NormalColor NormalSize
if not "%ERRORLEVEL%"=="0" (
  echo XP25_AERO_REMOVE=restore_failed > COM1
  exit /b 1
)
if exist "%T%\XP25Aero\XP25Aero.msstyles" del /f "%T%\XP25Aero\XP25Aero.msstyles"
if exist "%T%\XP25Aero" rmdir "%T%\XP25Aero"
if exist "%T%\XP25 Aero.theme" del /f "%T%\XP25 Aero.theme"
if exist "%SystemRoot%\Web\Wallpaper\XP25 Aero.bmp" del /f "%SystemRoot%\Web\Wallpaper\XP25 Aero.bmp"
if exist "%T%\XP25Aero" goto failed
if exist "%T%\XP25 Aero.theme" goto failed
if exist "%SystemRoot%\Web\Wallpaper\XP25 Aero.bmp" goto failed
echo XP25_AERO_REMOVE=0 > COM1
exit /b 0
:failed
echo XP25_AERO_REMOVE=1 > COM1
exit /b 1
