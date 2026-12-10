@echo off
rem ===================================================================
rem  Build loader-nopass.exe  (C++ edition, no-password variant)
rem
rem    host.cpp + loader.cpp + nopass.cpp -> _build\ours.exe
rem    merger.py                          -> loader-nopass.exe
rem
rem  Requires: Python + ziglang (pip install ziglang)
rem  and "LujiangzTweak loader.exe" in the GRANDPARENT directory (..\..).
rem  -Wl,/Brepro = byte-reproducible link.
rem ===================================================================
cd /d "%~dp0"
if not exist "_build" mkdir "_build"

python -m ziglang c++ -O2 -target x86-windows-gnu -nostdlib -fno-stack-protector -fno-exceptions -fno-rtti -fno-threadsafe-statics -DLJ_NO_LIBC -Wl,--entry,entry -Wl,--image-base=0x400000 -Wl,/Brepro -o "_build\ours.exe" host.cpp loader.cpp nopass.cpp
if errorlevel 1 (
  echo.
  echo COMPILE FAILED
  pause
  exit /b 1
)

python merger.py
if errorlevel 1 (
  echo.
  echo MERGE FAILED
  pause
  exit /b 1
)

echo.
echo BUILD OK  -^>  loader-nopass.exe  (run next to LujiangzTweak.exe)
pause
