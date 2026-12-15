@echo off
REM ============================================================
REM Run this on the HOST (not the VM). It simulates the phone:
REM   SOCKS5 TCP 192.168.74.1:8080 + HTTP proxy 192.168.74.1:8081
REM   UDP relay 192.168.74.1:1081 (SOCKS5 UDP ASSOCIATE)
REM Keep the window OPEN during the VM test.
REM Requires Python 3 on PATH.
REM ============================================================
chcp 65001 >nul
cd /d "%~dp0"
echo Starting FAKE PHONE proxy on 192.168.74.1:8080(SOCKS5)/8081(HTTP)/1081(UDP) ...
echo Keep this window open while the VM test runs. Press Ctrl+C to stop.
echo.
python socks5_lab_server.py
if errorlevel 1 (
  echo.
  echo [ERROR] python failed. Check: python --version
  echo         and that VMnet8 = 192.168.74.1 is up.
  pause
)
