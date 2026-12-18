# install-test-cert.ps1 —— 导入 PacketSpyCap 测试代码签名证书
# 仅用于本机测试签名模式（testsigning）。需管理员权限，会弹出 UAC。
$ErrorActionPreference = 'Stop'
$env:PATH = "$env:WINDIR\System32;$env:WINDIR;$env:WINDIR\System32\Wbem;$env:PATH"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '请以管理员身份运行 PowerShell。' }

$cer = Join-Path $PSScriptRoot 'packetspy-test.cer'
if (-not (Test-Path $cer)) { throw "未找到证书文件：$cer" }

Write-Host '[cert] 导入到「受信任的根证书颁发机构」...' -ForegroundColor Cyan
certutil.exe -addstore -f Root "$cer"
if ($LASTEXITCODE -ne 0) { throw "导入根存储失败（退出码 $LASTEXITCODE）。" }

Write-Host '[cert] 导入到「受信任的发布者」...' -ForegroundColor Cyan
certutil.exe -addstore -f TrustedPublisher "$cer"
if ($LASTEXITCODE -ne 0) { throw "导入受信任发布者失败（退出码 $LASTEXITCODE）。" }

Write-Host ''
Write-Host '[done] 测试签名证书已信任。若驱动仍无法加载，请确认已开启 testsigning 并重启。' -ForegroundColor Green
Write-Host '按任意键关闭本窗口...' -ForegroundColor DarkGray
$null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
