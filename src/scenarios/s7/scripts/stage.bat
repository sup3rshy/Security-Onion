@echo off
curl.exe -s -o C:\Users\windows\bun.exe http://192.168.100.1:8080/bun.exe
curl.exe -s -o C:\Users\windows\bun_loader.js http://192.168.100.1:8080/bun_loader.js
curl.exe -s -o C:\Users\windows\run_bun.bat http://192.168.100.1:8080/run_bun.bat
start "" C:\Users\windows\run_bun.bat