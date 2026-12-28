@echo off
setlocal
title PhishGuard Pro - Local Email Triage
cd /d "%~dp0"

echo ==================================================================
echo         PhishGuard Pro - Local Email Triage
echo ==================================================================
echo.

where javac >nul 2>nul
if %errorlevel% neq 0 (
    echo [WARNING] Java compiler javac not found in PATH.
    echo Launching PhishGuard Pro in standalone browser client mode...
    start "" "%~dp0public\index.html"
    pause
    exit /b
)

echo [1/4] Compiling PhishGuard Pro Java Source Code...
if not exist "bin" mkdir "bin"
javac --release 21 -d bin src\model\*.java src\analyzer\*.java src\server\*.java src\test\*.java src\Main.java

if %errorlevel% neq 0 (
    echo [ERROR] Compilation failed!
    echo Falling back to standalone browser client mode...
    start "" "%~dp0public\index.html"
    pause
    exit /b
)

echo [2/4] Executing Regression Check Suite...
java -cp bin Main --test
if %errorlevel% neq 0 (
    echo [ERROR] Regression checks failed. The server will not be started.
    pause
    exit /b 1
)

echo [3/4] Evaluating the synthetic training corpus...
java -cp bin Main --evaluate
if %errorlevel% neq 0 (
    echo [ERROR] Corpus evaluation failed. The server will not be started.
    pause
    exit /b 1
)

echo.
echo [4/4] Starting local server on http://127.0.0.1:8080 ...
start "" "http://127.0.0.1:8080"
java -cp bin Main 8080

pause
