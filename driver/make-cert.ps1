# make-cert.ps1 —— 生成本机测试代码签名证书，并导入受信任根 / 受信任发布者
# 仅用于 testsigning 测试模式下的本机驱动加载，不能用于公网分发或 WHQL。
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$existing = Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq 'CN=PacketSpy Test Code Signing' } | Select-Object -First 1

if ($existing) {
    Write-Host "[cert] 已存在测试证书：$($existing.Thumbprint)" -ForegroundColor Yellow
    $cert = $existing
} else {
    Write-Host '[cert] 生成自签代码签名证书（RSA 2048 / SHA256 / 5 年）...' -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject 'CN=PacketSpy Test Code Signing' `
        -Provider 'Microsoft Enhanced RSA and AES Cryptographic Provider' `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -KeyExportPolicy Exportable `
        -CertStoreLocation Cert:\LocalMachine\My `
        -NotAfter (Get-Date).AddYears(5)
}

$cerPath = Join-Path $root 'packetspy-test.cer'
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null

# 导入本机受信任根（让其成为受信链根）与受信任发布者（驱动加载策略）
Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null

$cert.Thumbprint | Set-Content (Join-Path $root 'cert-thumbprint.txt') -Encoding ascii
Write-Host "[cert] 指纹：$($cert.Thumbprint)" -ForegroundColor Green
Write-Host "[cert] 公钥证书：$cerPath（已导入 Root 与 TrustedPublisher）" -ForegroundColor Green
