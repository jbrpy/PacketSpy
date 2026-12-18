# update-cap.ps1 —— 重启进入测试模式后，卸载旧版并安装最新 PacketSpyCap
# 用法（管理员）：powershell -ExecutionPolicy Bypass -File .\update-cap.ps1
$ErrorActionPreference = 'Stop'
$env:PATH = "$env:WINDIR\System32;$env:WINDIR;$env:WINDIR\System32\Wbem;$env:PATH"
$root = $PSScriptRoot
$inf  = Join-Path $root 'package\packetspycap.inf'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '请以管理员身份运行 PowerShell。' }

$opt = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' `
        -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
if ($opt -notmatch 'TESTSIGNING') {
    Write-Warning '当前未运行在测试签名模式。请先重启（testsigning 已设为 Yes），再运行本脚本。'
    exit 2
}

Write-Host '[update] 卸载旧组件（若存在，网卡会短暂重置）...' -ForegroundColor Cyan
netcfg.exe -u MS_PacketSpyCap 2>&1 | Out-Host
Start-Sleep -Seconds 2

Write-Host '[update] 安装新版本 ...' -ForegroundColor Cyan
netcfg.exe -l "$inf" -c s -i MS_PacketSpyCap
if ($LASTEXITCODE -ne 0) { throw "netcfg 安装失败（退出码 $LASTEXITCODE），如火绒拦截请放行后重试。" }

Start-Sleep -Seconds 2
sc.exe query PacketSpyCap

Write-Host ''
Write-Host '[done] 若 STATE 为 RUNNING，可运行 test-reader.ps1 验证抓包数据。' -ForegroundColor Green
