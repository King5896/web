@echo off
cd /d %~dp0
set HOST=0.0.0.0
set PORT=8787
echo SMART SECURITY PATROL start wenawa: http://localhost:8787
node server.js
pause
