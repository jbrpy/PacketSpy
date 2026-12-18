# rebuild-package.ps1 —— 编译 -> 组装 inf/sys -> 生成 cat -> 测试签名
# 开发迭代用；产物在 .\package\，可直接用 install-cap.ps1 安装。
$ErrorActionPreference = 'Stop'
$root       = $PSScriptRoot
$driverRoot = Split-Path -Parent $root
$pkg        = Join-Path $root 'package'

# 1) 编译
$bat = Join-Path $root 'build-cap.bat'
cmd /c "$bat"
if ($LASTEXITCODE -ne 0) { throw "编译失败（退出码 $LASTEXITCODE）" }

# 2) 组装
New-Item -ItemType Directory -Force $pkg | Out-Null
Copy-Item (Join-Path $root 'build\x64\packetspycap.sys') $pkg -Force
Copy-Item (Join-Path $root 'packetspycap.inf') $pkg -Force
Remove-Item (Join-Path $pkg '*.cat') -Force -ErrorAction SilentlyContinue

# 3) catalog
$inf2cat = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x86\Inf2Cat.exe' -ErrorAction SilentlyContinue |
    Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
if (-not $inf2cat) { throw '未找到 Inf2Cat.exe' }
& $inf2cat /driver:"$pkg" /os:10_X64
if ($LASTEXITCODE -ne 0) { throw "inf2cat 失败（退出码 $LASTEXITCODE）" }

# 4) 签名 sys + cat
$thumbFile = Join-Path $driverRoot 'cert-thumbprint.txt'
if (-not (Test-Path $thumbFile)) { throw '缺少 cert-thumbprint.txt，请先运行 make-cert.ps1' }
$thumb = (Get-Content $thumbFile -Raw).Trim()
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
    Sort-Object FullName | Select-Object -Last 1 -ExpandProperty FullName
if (-not $signtool) { throw '未找到 signtool.exe' }

& $signtool sign /sm /s My /fd sha256 /sha1 $thumb `
    (Join-Path $pkg 'packetspycap.sys') (Join-Path $pkg 'packetspycap.cat')
if ($LASTEXITCODE -ne 0) { throw "签名失败（退出码 $LASTEXITCODE）" }

Write-Host '[package] 完成：' -ForegroundColor Green
Get-ChildItem $pkg | Select-Object Name, Length | Format-Table -AutoSize
