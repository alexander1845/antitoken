param([string]$Configuration = 'Release')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    dotnet restore TokenVault.sln
    if ($LASTEXITCODE -ne 0) { throw 'Restore failed' }
    dotnet build TokenVault.sln -c $Configuration --no-restore
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
    dotnet run --project tests/TokenVault.Tests -c $Configuration --no-build
    if ($LASTEXITCODE -ne 0) { throw 'Security tests failed' }
    dotnet publish src/TokenVault.App -c $Configuration -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o artifacts/TokenVault
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed' }
    if (Test-Path "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") { & "$PSScriptRoot/Build-Installer.ps1" }
    else { Write-Host 'Skipped TokenVault-Setup.exe: Inno Setup 6 is not installed.' }
    Write-Host "Done: artifacts/TokenVault/TokenVault.exe (keep AuthlibProbe.java next to it)."
} finally { Pop-Location }
