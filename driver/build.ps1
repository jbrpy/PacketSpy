# build.ps1 —— 编译 PacketSpyMin 内核驱动（x64）并默认用测试证书签名
#
# 说明：本机 VS18 BuildTools 未集成 WDK 的 MSBuild 平台工具集
# （WindowsKernelModeDriver10.0），因此这里不使用 .vcxproj/MSBuild，
# 而是调用 build-cli.bat，直接用 vcvars64 + WDK 的 cl/link 生成 .sys。
# 等将来安装了带 WDK VSIX 的 VS2022，才可改回 MSBuild 工程构建。
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File .\build.ps1            # 编译 + 签名
#   powershell -ExecutionPolicy Bypass -File .\build.ps1 -NoSign    # 只编译
param(
    [switch]$NoSign
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$bat  = Join-Path $root 'build-cli.bat'
if (-not (Test-Path $bat)) { throw "找不到构建脚本：$bat" }

Write-Host '[build] 使用命令行 WDK 构建（cl/link）...' -ForegroundColor Cyan
cmd /c "$bat"
if ($LASTEXITCODE -ne 0) { throw "编译失败（退出码 $LASTEXITCODE）" }

$sys = Join-Path $root 'build\x64\PacketSpyMin.sys'
if (-not (Test-Path $sys)) { throw "编译结束但未找到产物：$sys" }

$sys | Set-Content (Join-Path $root 'sys-path.txt') -Encoding ascii
Write-Host "[build] 产物：$sys" -ForegroundColor Green

if (-not $NoSign) {
    $sign = Join-Path $root 'sign.ps1'
    if (Test-Path $sign) {
        Write-Host '[build] 开始签名...' -ForegroundColor Cyan
        & $sign
        if ($LASTEXITCODE -ne 0) { throw "签名失败（退出码 $LASTEXITCODE）" }
    }
} else {
    Write-Host '[build] 已指定 -NoSign，跳过签名。' -ForegroundColor DarkGray
}
