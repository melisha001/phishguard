@echo off
title PhishGuard AI - Unified Launcher
color 0B
echo ========================================================
echo         Starting PhishGuard AI Full Stack Platform
echo ========================================================
echo.

cd /d "%~dp0"

echo [1/2] Launching Spring Boot Java 17 Backend on port 8080...
start "PhishGuard AI - Backend (Port 8080)" cmd /k "cd backend && mvn spring-boot:run -Dspring-boot.run.profiles=dev"

echo [2/2] Launching React Vite Frontend on port 5173...
start "PhishGuard AI - Frontend (Port 5173)" cmd /k "cd frontend && npm run dev"

echo.
echo ========================================================
echo   Services are starting in dedicated terminal windows!
echo   - Backend:  http://localhost:8080
echo   - Frontend: http://localhost:5173
echo ========================================================
echo.
pause
