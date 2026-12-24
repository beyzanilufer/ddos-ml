@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0src"
python live_detect.py --model ../outputs/lgbm_model.joblib --replay ../data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv.gz --rate 2000
pause
