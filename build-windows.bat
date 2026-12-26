@echo off
REM Costruisce Lanterna.exe su Windows 11.
REM Requisiti: Python 3.11-3.13 installato (con "Add Python to PATH").

echo === Installazione dipendenze ===
python -m pip install --upgrade pip
python -m pip install pyinstaller yara-x watchdog

echo.
echo === Compilazione eseguibile ===
python -m PyInstaller lanterna.spec

echo.
echo Fatto. L'eseguibile si trova in:  dist\Lanterna.exe
echo (Per usare anche ClamAV, installa ClamAV per Windows da clamav.net.)
pause
