# Authenticode-signs one file with the certificate in SIGNING_CERT_PFX_BASE64 / SIGNING_CERT_PASSWORD (release workflow).
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$pfx = Join-Path $env:RUNNER_TEMP 'signing.pfx'
[IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:SIGNING_CERT_PFX_BASE64))
try {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
    & $signtool.FullName sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com /f $pfx /p $env:SIGNING_CERT_PASSWORD $Path
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed' }
} finally { Remove-Item $pfx -Force }
