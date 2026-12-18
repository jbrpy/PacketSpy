# uninstall-cap.ps1 —— 卸载 PacketSpyCap NDIS 过滤器（会短暂重置网卡绑定，属正常）
# 用法：管理员 PowerShell 执行  powershell -ExecutionPolicy Bypass -File .\uninstall-cap.ps1
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '请以管理员身份运行 PowerShell。' }

Write-Host '[uninstall] 停止并移除 MS_PacketSpyCap ...' -ForegroundColor Cyan
netcfg.exe -u MS_PacketSpyCap
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Warning "netcfg 卸载返回 $code（组件可能本就未安装）。"
} else {
    Write-Host '[done] PacketSpyCap 已卸载。' -ForegroundColor Green
}

Write-Host '残留服务查询：' -ForegroundColor Cyan
sc.exe query PacketSpyCap 2>$null
