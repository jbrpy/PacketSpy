# sign.ps1 —— 用测试证书以 SHA256 内嵌签名 PacketSpyMin.sys
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$thumbFile = Join-Path $root 'cert-thumbprint.txt'
if (-not (Test-Path $thumbFile)) { throw '缺少证书指纹，请先运行 make-cert.ps1' }
$thumb = (Get-Content $thumbFile -Raw).Trim()

# 定位最新 signtool
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
    Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
if (-not $signtool) { throw '未找到 signtool.exe（Windows SDK）' }

# 定位 sys：优先 build 记录，其次递归搜索
$sys = $null
$pathFile = Join-Path $root 'sys-path.txt'
if (Test-Path $pathFile) {
    $p = (Get-Content $pathFile -Raw).Trim()
    if (Test-Path $p) { $sys = Get-Item $p }
}
if (-not $sys) {
    $sys = Get-ChildItem -Path $root -Recurse -Filter 'PacketSpyMin.sys' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
}
if (-not $sys) { throw '未找到 PacketSpyMin.sys，请先运行 build.ps1' }

Write-Host "[sign] $($sys.FullName)" -ForegroundColor Cyan
& $signtool sign /sm /s My /fd sha256 /sha1 $thumb $sys.FullName
if ($LASTEXITCODE -ne 0) { throw "签名失败（退出码 $LASTEXITCODE）" }

Write-Host '[sign] 校验签名...' -ForegroundColor Cyan
# 注意：不能用 `signtool verify /kp`——它强制要求链到微软根（WHQL），
# 自签测试证书必报 "does not chain to a Microsoft Root"，但在
# testsigning 模式 + 已导入 Root/TrustedPublisher 下驱动可正常加载。
$sig = Get-AuthenticodeSignature $sys.FullName
if ($sig.Status -eq 'Valid') {
    Write-Host "[sign] 签名有效：$($sig.SignerCertificate.Subject)" -ForegroundColor Green
} else {
    Write-Warning "签名状态：$($sig.Status) — $($sig.StatusMessage)"
    Write-Warning '若尚未导入测试证书，请先运行 make-cert.ps1；加载还需开启 testsigning 并重启。'
}
