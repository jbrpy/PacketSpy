@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist "node_modules\electron\dist\electron.exe" (
    echo 首次运行正在安装依赖...
    call npm install
)
start "" "node_modules\electron\dist\electron.exe" "%~dp0"
