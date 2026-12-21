# Starts a published TokenVault.exe on a clean Windows machine (CI), walks through the first-run screens and the main
# pages with UI Automation, and saves a screenshot of each to $OutDir. Doubles as a smoke test: it fails if the app
# doesn't start or crashes. Changes the machine (sandbox setup, C:\TokenVault), so only run it on a throwaway runner.
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int cmd);
}
'@
New-Item -ItemType Directory -Force $OutDir | Out-Null
$crashLog = Join-Path $env:LOCALAPPDATA 'TokenVault\Data\crash.log'
$failures = [System.Collections.Generic.List[string]]::new()
$A = [System.Windows.Automation.AutomationElement]

function Start-App {
    $script:proc = Start-Process -FilePath $Exe -PassThru
    for ($i = 0; $i -lt 90; $i++) {
        Start-Sleep -Milliseconds 500
        $script:proc.Refresh()
        if ($script:proc.HasExited) { Show-Crash; throw "TokenVault.exe exited with code $($script:proc.ExitCode)" }
        if ($script:proc.MainWindowHandle -ne 0 -and $script:proc.MainWindowTitle -eq 'Token Vault') { break }
    }
    if ($script:proc.MainWindowHandle -eq 0) { Show-Crash; throw 'No window appeared within 45 s.' }
    Start-Sleep -Seconds 3
    if (Test-Path $crashLog) { Show-Crash; throw 'Token Vault reported a crash.' }
    $script:window = $A::FromHandle($script:proc.MainWindowHandle)
}

function Show-Crash {
    if (Test-Path $crashLog) { Write-Host '--- crash.log ---'; Get-Content $crashLog | Write-Host }
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = '.NET Runtime' } -MaxEvents 2 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host '--- .NET Runtime event ---'; Write-Host $_.Message }
}

function Save-Shot([string]$Name) {
    $hwnd = $script:proc.MainWindowHandle
    [Win]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 700
    $r = $script:window.Current.BoundingRectangle
    $bitmap = New-Object System.Drawing.Bitmap ([int]$r.Width), ([int]$r.Height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen([int]$r.X, [int]$r.Y, 0, 0, $bitmap.Size)
    $bitmap.Save((Join-Path $OutDir "$Name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $graphics.Dispose(); $bitmap.Dispose()
    Write-Host "Saved $Name.png"
}

function Find-Control([string]$Name, [string]$Type = 'Button') {
    $types = @{ Button = [System.Windows.Automation.ControlType]::Button; RadioButton = [System.Windows.Automation.ControlType]::RadioButton
                Edit = [System.Windows.Automation.ControlType]::Edit }
    $condition = New-Object System.Windows.Automation.AndCondition (
        (New-Object System.Windows.Automation.PropertyCondition ($A::NameProperty, $Name)),
        (New-Object System.Windows.Automation.PropertyCondition ($A::ControlTypeProperty, $types[$Type])))
    for ($i = 0; $i -lt 20; $i++) {
        $found = $script:window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $condition)
        if ($found) { return $found }
        Start-Sleep -Milliseconds 500
    }
    throw "Couldn't find $Type '$Name'."
}

function Invoke-Control([string]$Name, [string]$Type = 'Button', [int]$Wait = 1500) {
    $control = Find-Control $Name $Type
    if ($Type -eq 'RadioButton') { $control.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() }
    else { $control.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }
    Start-Sleep -Milliseconds $Wait
}

function Set-Text([string]$Name, [string]$Text, [int]$Wait = 1500) {
    (Find-Control $Name 'Edit').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
    Start-Sleep -Milliseconds $Wait
}

function Step([string]$What, [scriptblock]$Action) {
    try { & $Action } catch { $failures.Add("${What}: $($_.Exception.Message)"); Write-Host "::warning::${What}: $($_.Exception.Message)" }
}
# ---- Dark theme (the default, whatever Windows uses), first run
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' AppsUseLightTheme 1 -Type DWord -Force
Start-App
Step 'first run' { Save-Shot '01-first-run' }
Step 'mods'      { Invoke-Control "Let's play"; Save-Shot '02-mods' }
Step 'find mods' { Invoke-Control 'Find mods' 'RadioButton' -Wait 6000; Save-Shot '03-find-mods' }  # popular mods, from Modrinth
Step 'search'    { Set-Text 'Search Modrinth' 'minimap' -Wait 5000; Save-Shot '04-search' }
Step 'servers'   { Invoke-Control 'Servers' 'RadioButton'; Set-Text 'Server address' 'mc.hypixel.net' -Wait 300; Invoke-Control 'Add server' -Wait 5000; Save-Shot '05-servers' }
Step 'share'     { Invoke-Control 'Share' 'RadioButton'; Save-Shot '12-share' }
Step 'code'      { Invoke-Control 'I have a code' 'RadioButton'; Set-Text "Friend's code" 'TV1-00000-00000-00000-00000-0000' -Wait 500; Save-Shot '14-friend-code' }
Step 'menu'      { Invoke-Control 'Mods' 'RadioButton'; Invoke-Control 'More actions' -Wait 800; Save-Shot '13-instance-menu'; [System.Windows.Forms.SendKeys]::SendWait('{ESC}'); Start-Sleep -Milliseconds 500 }
Step 'settings'  { Invoke-Control 'Settings'; Save-Shot '06-protection'; Invoke-Control 'Close settings' }
Step 'play'      {
    Invoke-Control 'Mods' 'RadioButton'
    Invoke-Control 'Play' -Wait 2000
    Save-Shot '07-setup-prompt'
    Invoke-Control 'Continue' -Wait 9000   # runs the one-time setup (no UAC prompt on CI runners), then starts downloading
    Save-Shot '08-launching'
}
Step 'stop'      { Invoke-Control 'Stop' -Wait 2500 }
$proc.Refresh()
if ($proc.HasExited) { Show-Crash; throw "Token Vault exited during the run (code $($proc.ExitCode))." }
Stop-Process -Id $proc.Id -Force
Start-Sleep -Seconds 2

# ---- Light theme (chosen in Settings), returning player
$config = Join-Path $env:LOCALAPPDATA 'TokenVault\Data\config.json'
$json = Get-Content $config -Raw | ConvertFrom-Json
$json | Add-Member -NotePropertyName Theme -NotePropertyValue 'light' -Force
$json | ConvertTo-Json -Depth 10 | Set-Content $config -Encoding utf8
Start-App
Step 'mods-light'       { Save-Shot '09-mods-light' }
Step 'find-mods-light'  { Invoke-Control 'Find mods' 'RadioButton' -Wait 6000; Save-Shot '10-find-mods-light' }
Step 'protection-light' { Invoke-Control 'Settings'; Save-Shot '11-protection-light' }
$proc.Refresh()
if ($proc.HasExited) { Show-Crash; throw "Token Vault exited during the dark-theme run (code $($proc.ExitCode))." }
Stop-Process -Id $proc.Id -Force

if ($failures.Count -gt 0) { Write-Host "Steps that didn't work:"; $failures | ForEach-Object { Write-Host "  $_" } }