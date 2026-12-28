# PowerShell Launcher for PhishGuard Pro
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "              PhishGuard Pro - Local Email Triage                  " -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Cyan

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $scriptDir

# Check Java
if (Get-Command javac -ErrorAction SilentlyContinue) {
    Write-Host "`n[1/3] Compiling PhishGuard Pro Java Source Code..." -ForegroundColor Yellow
    if (-not (Test-Path "bin")) { New-Item -ItemType Directory -Path "bin" | Out-Null }
    
    javac --release 21 -d bin src\model\*.java src\analyzer\*.java src\server\*.java src\test\*.java src\Main.java
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Compilation successful!" -ForegroundColor Green

        Write-Host "`n[2/3] Running Automated Test Suite..." -ForegroundColor Yellow
        java -cp bin Main --test
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Regression checks failed. The server will not be started."
            exit 1
        }

        Write-Host "`n[3/4] Evaluating the synthetic training corpus..." -ForegroundColor Yellow
        java -cp bin Main --evaluate
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Corpus evaluation failed. The server will not be started."
            exit 1
        }

        Write-Host "`n[4/4] Starting local UI at http://127.0.0.1:8080 ..." -ForegroundColor Yellow
        Start-Process "http://127.0.0.1:8080"
        java -cp bin Main 8080
    } else {
        Write-Host "Compilation failed. Launching standalone web client..." -ForegroundColor Red
        Start-Process "$scriptDir\public\index.html"
    }
} else {
    Write-Host "Java not found. Launching standalone web client in browser..." -ForegroundColor Yellow
    Start-Process "$scriptDir\public\index.html"
}
