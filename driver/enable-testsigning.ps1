# enable-testsigning.ps1 —— 开启 Windows 测试签名模式（官方开发机制，非破解）
# 前置：BIOS 已关闭 Secure Boot（本机检测：SecureBoot=False，满足）。
# 执行后必须重启才生效。本脚本不会自动重启，请自行保存工作后重启。
# 回滚：以管理员运行  bcdedit /set testsigning off  然后重启。
$ErrorActionPreference = 'Stop'

$secureBoot = $false
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = $false }
if ($secureBoot) {
    Write-Warning '检测到 Secure Boot 仍开启。请先在 BIOS/UEFI 中关闭 Secure Boot，再运行本脚本。'
    exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '请以管理员身份运行 PowerShell。' }

bcdedit /set testsigning on
Write-Host ''
Write-Host '已设置 testsigning=Yes。请保存所有工作后手动重启电脑。' -ForegroundColor Yellow
Write-Host '重启后桌面右下角会出现“测试模式”水印，属正常现象。' -ForegroundColor DarkGray
