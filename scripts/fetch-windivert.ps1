# 下载并校验官方 WinDivert 2.2.2 运行时（签名内核驱动 + DLL）。
# 安装包通过 package.json > build.extraResources 从 vendor/windivert/sdk 打包。
# 用法： powershell -ExecutionPolicy Bypass -File scripts\fetch-windivert.ps1
$ErrorActionPreference = 'Stop'

$Version = '2.2.2'
$Url = "https://github.com/basil00/WinDivert/releases/download/v$Version/WinDivert-$Version-A.zip"
$ExpectedSize = 405137
$ExpectedSha256 = '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'

$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root 'vendor\windivert'
$zip = Join-Path $dir "WinDivert-$Version-A.zip"
New-Item -ItemType Directory -Force $dir | Out-Null

if (-not (Test-Path $zip)) {
  Write-Host "下载 $Url"
  Invoke-WebRequest -Uri $Url -OutFile $zip -TimeoutSec 180
}

$size = (Get-Item $zip).Length
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($size -ne $ExpectedSize -or $hash -ne $ExpectedSha256) {
  Remove-Item $zip -Force
  throw "WinDivert 校验失败（size=$size sha256=$hash），已删除压缩包，请重试。"
}
Write-Host "校验通过 SHA256=$hash"

Expand-Archive -Path $zip -DestinationPath (Join-Path $dir 'sdk') -Force

$sys = Join-Path $dir "sdk\WinDivert-$Version-A\x64\WinDivert64.sys"
$sig = Get-AuthenticodeSignature $sys
Write-Host "驱动签名：$($sig.Status) / $($sig.SignerCertificate.Subject)"
if ($sig.Status -ne 'Valid') { throw 'WinDivert64.sys 数字签名无效，停止。' }
Write-Host '完成：' (Join-Path $dir "sdk\WinDivert-$Version-A\x64")
