# install-cap.ps1 —— 安装 PacketSpyCap NDIS 轻量过滤驱动
# 前提：已开启 testsigning 并【重启】（运行态 SystemStartOptions 含 TESTSIGNING），
#       测试证书已导入本机 Root/TrustedPublisher，火绒放行 netcfg/驱动加载。
# 用法：管理员 PowerShell 执行  powershell -ExecutionPolicy Bypass -File .\install-cap.ps1
#       仅预装文件（当前不加载）可加  -Force
param(
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$inf  = Join-Path $root 'package\packetspycap.inf'

if (-not (Test-Path $inf)) { throw "找不到 $inf，请先运行 rebuild-package.ps1" }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '请以管理员身份运行 PowerShell。' }

$opt = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' `
        -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
$testMode = ($opt -match 'TESTSIGNING')

if (-not $testMode -and -not $Force) {
    Write-Warning '当前系统尚未运行在测试签名模式（未检测到 TESTSIGNING 启动选项）。'
    Write-Warning '请先运行上一级的 enable-testsigning.ps1 并重启，再安装本驱动。'
    Write-Warning '如确需仅把驱动包预装到驱动存储（本次不加载），请加 -Force 重试。'
    exit 2
}

Write-Host '[install] 使用 netcfg 安装 NDIS 过滤器 MS_PacketSpyCap ...' -ForegroundColor Cyan
netcfg.exe -l "$inf" -c s -i MS_PacketSpyCap
if ($LASTEXITCODE -ne 0) { throw "netcfg 安装失败（退出码 $LASTEXITCODE）。若火绒拦截请放行后重试。" }

Start-Sleep -Seconds 2
Write-Host '---- sc query PacketSpyCap ----' -ForegroundColor Cyan
sc.exe query PacketSpyCap

Write-Host ''
Write-Host '[done] 若状态为 RUNNING 且网络正常，说明 NDIS 过滤器已绑定网卡。' -ForegroundColor Green
Write-Host '       本阶段为透传骨架，尚不向上层送抓包数据（下一阶段实现）。' -ForegroundColor DarkGray
