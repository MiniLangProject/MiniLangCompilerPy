#requires -Version 7.0
# Compile and run the Windows X.509 interop test with a short-lived .NET fixture.
param(
    [Parameter(Mandatory)]
    [string]$Compiler
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compilerPath = (Resolve-Path -LiteralPath $Compiler).Path
$out = (New-Item -ItemType Directory -Force (Join-Path $root 'build/x509-test')).FullName
$program = Join-Path $out 'crypto_x509.exe'
$source = Join-Path $PSScriptRoot 'crypto_x509.ml2'
$arguments = @($source, $program, '--target', 'windows-x64', '-I', $root)
if ([IO.Path]::GetExtension($compilerPath) -ieq '.py') { & python $compilerPath @arguments }
else { & $compilerPath @arguments }
if ($LASTEXITCODE -ne 0) { throw 'X.509 test compilation failed.' }

$hash = [Security.Cryptography.HashAlgorithmName]::SHA256
$padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
$now = [DateTimeOffset]::UtcNow
$caKey = [Security.Cryptography.RSA]::Create(2048)
$otherKey = [Security.Cryptography.RSA]::Create(2048)
$leafKey = [Security.Cryptography.RSA]::Create(2048)
$ca = $null
$other = $null
$leaf = $null
$identity = $null
$pfxPath = Join-Path $out 'leaf.p12'
try {
    $caRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=MiniLang stdlib root', $caKey, $hash, $padding)
    $otherRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=MiniLang stdlib root', $otherKey, $hash, $padding)
    foreach ($request in $caRequest, $otherRequest) {
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    }
    $ca = $caRequest.CreateSelfSigned($now.AddHours(-2), $now.AddDays(1))
    $other = $otherRequest.CreateSelfSigned($now.AddHours(-2), $now.AddDays(1))
    $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=MiniLang stdlib test', $leafKey, $hash, $padding)
    $leaf = $leafRequest.Create($ca, $now.AddHours(-1), $now.AddHours(1), [byte[]](42))
    $identity = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leaf, $leafKey)

    $rootPath = Join-Path $out 'root.der'
    $otherPath = Join-Path $out 'other.der'
    $signaturePath = Join-Path $out 'signature.bin'
    $password = 'stdlib-test'
    [IO.File]::WriteAllBytes($rootPath, $ca.RawData)
    [IO.File]::WriteAllBytes($otherPath, $other.RawData)
    [IO.File]::WriteAllBytes($pfxPath, $identity.Export('Pfx', $password))
    $message = [Text.Encoding]::UTF8.GetBytes('MiniLang RSA interop')
    [IO.File]::WriteAllBytes($signaturePath, $leafKey.SignData($message, $hash, $padding))

    & $program $rootPath $otherPath $pfxPath $password $signaturePath
    if ($LASTEXITCODE -ne 0) { throw 'X.509 interoperability test failed.' }
}
finally {
    if (Test-Path -LiteralPath $pfxPath) { Remove-Item -LiteralPath $pfxPath }
    foreach ($resource in $identity, $leaf, $other, $ca, $leafKey, $otherKey, $caKey) {
        if ($null -ne $resource) { $resource.Dispose() }
    }
}
