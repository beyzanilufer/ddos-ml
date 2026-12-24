@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
echo === 1/2 Kutuphaneler kuruluyor ===
python -m pip install -r requirements.txt
echo.
echo === 2/2 Model egitiliyor ===
cd src
python train.py --data ../data --out ../outputs
echo.
echo Bitti. Sonuclar: outputs klasoru
pause
