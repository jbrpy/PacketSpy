# load.ps1 —— 注册并启动 PacketSpyMin 内核服务（需已开启 testsigning 并重启）
# 用法：以管理员身份运行 powershell -ExecutionPolicy Bypass -File .\load.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$svc = 'PacketSpyMin'

$sys = $null
$pathFile = Join-Path $root 'sys-path.txt'
if (Test-Path $pathFile) {
    $p = (Get-Content $pathFile -Raw).Trim()
    if (Test-Path $p) { $sys = $p }
}
if (-not $sys) {
    $f = Get-ChildItem -Path $root -Recurse -Filter 'PacketSpyMin.sys' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($f) { $sys = $f.FullName }
}
if (-not $sys) { throw '未找到 PacketSpyMin.sys，请先 build + sign。' }

Write-Host "[load] 驱动：$sys" -ForegroundColor Cyan

# 若已存在则先清理
sc.exe stop $svc 2>$null | Out-Null
Start-Sleep -Milliseconds 400
sc.exe delete $svc 2>$null | Out-Null
Start-Sleep -Milliseconds 400

# type= kernel，start= demand（手动）；注意 sc 的等号后必须有空格
$binPath = '\??\' + $sys
$create = sc.exe create $svc type= kernel start= demand error= normal binPath= $binPath
Write-Host ($create -join "`n")

$start = sc.exe start $svc
Write-Host ($start -join "`n")

Start-Sleep -Milliseconds 600
Write-Host '---- sc query ----' -ForegroundColor Cyan
sc.exe query $svc

Write-Host "`n[done] 若状态为 RUNNING 即签名与加载链路通过。" -ForegroundColor Green
Write-Host '       内核调试输出可用 DebugView（Capture -> Capture Kernel）查看。' -ForegroundColor DarkGray
