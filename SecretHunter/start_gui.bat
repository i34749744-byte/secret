@echo off
title 🚀 SecretHunter PRO GUI
cd /d "%~dp0"

echo ==========================================
echo   🚀 Запуск SecretHunter PRO GUI
echo ==========================================
echo.

python secrethunter_gui.py

if errorlevel 1 (
    echo.
    echo ❌ Ошибка запуска. Проверь Python и файл secrethunter_gui.py
)

echo.
pause
