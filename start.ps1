# PhishGuard AI Unified Launcher (PowerShell)
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "      Starting PhishGuard AI Full Stack Platform        " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "[1/2] Launching Spring Boot Java 17 Backend on port 8080..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ScriptDir\backend'; Write-Host '--- PhishGuard AI Backend ---' -ForegroundColor Cyan; mvn spring-boot:run -Dspring-boot.run.profiles=dev"

Write-Host "[2/2] Launching React Vite Frontend on port 5173..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ScriptDir\frontend'; Write-Host '--- PhishGuard AI Frontend ---' -ForegroundColor Cyan; npm run dev"

Write-Host ""
Write-Host "Both services have been launched in separate active consoles:" -ForegroundColor Yellow
Write-Host "  - Backend API:  http://localhost:8080" -ForegroundColor White
Write-Host "  - Frontend App: http://localhost:5173" -ForegroundColor White
Write-Host "========================================================" -ForegroundColor Cyan
