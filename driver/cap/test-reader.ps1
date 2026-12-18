# test-reader.ps1 —— 让 packetspy-reader 抓取若干秒并统计 pcap 包数
# 前提：PacketSpyCap 已 RUNNING（先运行 update-cap.ps1）。
# 用法：powershell -ExecutionPolicy Bypass -File .\test-reader.ps1 [-Seconds 6]
param(
    [int]$Seconds = 6
)
$ErrorActionPreference = 'Stop'
$env:PATH = "$env:WINDIR\System32;$env:WINDIR;$env:WINDIR\System32\Wbem;$env:PATH"
$root = $PSScriptRoot
$exe  = Join-Path $root 'package\reader\packetspy-reader.exe'
$pcap = Join-Path $root 'capture-test.pcap'
$err  = Join-Path $root 'reader-stderr.log'

if (-not (Test-Path $exe)) { throw "找不到 $exe" }

$svc = sc.exe query PacketSpyCap | Out-String
if ($svc -notmatch 'RUNNING') {
    Write-Warning 'PacketSpyCap 当前不是 RUNNING，请先运行 update-cap.ps1。'
}

Remove-Item $pcap,$err -Force -ErrorAction SilentlyContinue
Write-Host "[test] 抓取 $Seconds 秒（期间可 ping / 打开网页制造流量）..." -ForegroundColor Cyan

$p = Start-Process -FilePath $exe `
    -RedirectStandardOutput $pcap -RedirectStandardError $err `
    -NoNewWindow -PassThru
Start-Sleep -Seconds $Seconds
if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }

if (Test-Path $err) {
    $e = Get-Content $err -Raw
    if ($e) { Write-Host "[reader stderr] $e" -ForegroundColor DarkYellow }
}

if (-not (Test-Path $pcap)) { throw '未生成 pcap 文件。' }
$bytes = (Get-Item $pcap).Length
Write-Host ("[test] 输出 {0} 字节 -> {1}" -f $bytes, $pcap) -ForegroundColor Green

# 用 Node 统计 pcap 分组数（全局头 24 字节，记录头 16 字节 + incl_len）
$counter = @'
const fs=require("fs");
const b=fs.readFileSync(process.argv[1]);
if(b.length<24){console.log("包数: 0（文件过短）");process.exit(0);}
let off=24,n=0;
while(off+16<=b.length){
  const incl=b.readUInt32LE(off+8);
  n++; off += 16+incl;
  if(incl===0||off>b.length) break;
}
console.log("pcap 分组数:",n);
'@
$tmp = Join-Path $env:TEMP 'ps-pcap-count.cjs'
Set-Content -Path $tmp -Value $counter -Encoding UTF8
node $tmp $pcap
