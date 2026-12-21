# Packs artifacts/TokenVault (made by Build.ps1 or the release workflow) into artifacts/installer/TokenVault-Setup.exe.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$iscc = @((Get-Command iscc -ErrorAction SilentlyContinue).Source, "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is missing. Get it from https://jrsoftware.org/isdl.php' }
$v = (Get-Item "$root/artifacts/TokenVault/TokenVault.exe").VersionInfo
& $iscc /Qp "/DAppVersion=$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart)" "$root/installer/TokenVault.iss"
if ($LASTEXITCODE -ne 0) { throw 'Building the installer failed' }
