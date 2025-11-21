@echo off
echo ========================================
echo OnyxSpear Port Scanner - Quick Test
echo ========================================
echo.

echo Step 1: Creating a port scan task...
echo Target: scanme.nmap.org (official nmap test server)
echo.

curl -X POST "http://localhost:3000/api/tasks" ^
  -H "Content-Type: application/json" ^
  -d "{\"target\": \"scanme.nmap.org\", \"modules\": [\"port_scan\"]}"

echo.
echo.
echo ----------------------------------------
echo Task created! Waiting 10 seconds for scan to complete...
echo ----------------------------------------
timeout /t 10 /nobreak

echo.
echo Step 2: Checking task status (Task ID: 1)
echo.

curl -X GET "http://localhost:3000/api/tasks/1"

echo.
echo.
echo ========================================
echo Test Complete!
echo ========================================
echo.
echo If you see "status": "completed" and results with open ports, it worked!
echo.
pause
