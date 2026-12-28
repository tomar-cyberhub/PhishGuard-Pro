@echo off
title PhishGuard Pro - Standalone Browser Mode
cd /d "%~dp0"
echo Opening PhishGuard Pro Standalone Console in default browser...
start "" "%~dp0public\index.html"
exit
