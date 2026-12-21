# Installs, opens, updates, reinstalls and uninstalls Token Vault the way a player would, and saves pictures of setup.
# Changes the machine, so only run it on a throwaway runner.
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
New-Item -ItemType Directory -Force $OutDir | Out-Null
$Setup = (Resolve-Path $Setup).Path
$dir = "$env:LOCALAPPDATA\Programs\Token Vault"; $exe = "$dir\TokenVault.exe"
$data = "$env:LOCALAPPDATA\TokenVault\Data"
$entry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{7E2B9C64-51D8-4B0E-9A37-C6F04D8B12A5}_is1'
$links = "$([Environment]::GetFolderPath('Programs'))\Token Vault.lnk", "$([Environment]::GetFolderPath('Desktop'))\Token Vault.lnk"

function Check([bool]$Ok, [string]$What) { if (-not $Ok) { Save-Shot 'failed'; throw "FAIL: $What" }; Write-Host "ok   $What" }
function Wait-For([scriptblock]$Test, [string]$What, [int]$Seconds = 60) {
    for ($i = 0; $i -lt $Seconds * 2; $i++) { if (& $Test) { Write-Host "ok   $What"; return }; Start-Sleep -Milliseconds 500 }
    Check $false $What
}
function Save-Shot([string]$Name) {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bitmap); $g.CopyFromScreen(0, 0, 0, 0, $bitmap.Size)
    $bitmap.Save((Join-Path (Resolve-Path $OutDir) "$Name.png")); $g.Dispose(); $bitmap.Dispose()
}
function App { Get-Process TokenVault -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } }
function Wizard { Get-Process | Where-Object { $_.MainWindowTitle -eq 'Token Vault Setup' } | Select-Object -First 1 }
function Press-Enter { [void](New-Object -ComObject WScript.Shell).AppActivate((Wizard).Id); Start-Sleep -Milliseconds 500; [System.Windows.Forms.SendKeys]::SendWait('{ENTER}') }
function Close-App { App | Stop-Process -Force; Wait-For { -not (App) } 'Token Vault closed'; Start-Sleep 1 }

# By hand: Install, then Finish, which opens the app.
Start-Process $Setup
Wait-For { Wizard } 'setup opens'
Start-Sleep 2; Save-Shot '1-install'
Press-Enter
Wait-For { (Test-Path $entry) } 'one press installs it'
Start-Sleep 4; Save-Shot '2-finished'
foreach ($link in $links) { Check (Test-Path $link) "shortcut $link" }
$version = (Get-ItemProperty $entry).DisplayVersion
Press-Enter
Wait-For { (App) -and (App).MainWindowTitle -eq 'Token Vault' } 'Finish opens Token Vault from its new home'
Start-Sleep 4; Save-Shot '3-opened'
Check (Test-Path $data) 'its data is kept outside the program folder'
Close-App

# What the app's own updater leaves behind: the old program renamed, and an outdated version in Installed apps.
Move-Item $exe "$exe.old"; Copy-Item "$exe.old" $exe
Set-ItemProperty $entry DisplayVersion '0.0.1'
Start-Process $exe
Wait-For { (Get-ItemProperty $entry).DisplayVersion -eq $version } "Installed apps shows $version after an update"
Wait-For { -not (Test-Path "$exe.old") } 'the old program is cleaned up'
Close-App

# Running a newer setup over it, then removing it.
$p = Start-Process $Setup '/VERYSILENT /SUPPRESSMSGBOXES' -Wait -PassThru
Check ($p.ExitCode -eq 0 -and (Test-Path $exe)) 'setup runs over an existing install'
Start-Process "$dir\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES'
Wait-For { -not (Test-Path $dir) } 'uninstall removes the program folder'
Wait-For { -not (Test-Path $entry) } 'uninstall removes the Installed apps entry'
foreach ($link in $links) { Check (-not (Test-Path $link)) "uninstall removes $link" }
Check (Test-Path $data) 'uninstall keeps the player''s data unless they ask'
