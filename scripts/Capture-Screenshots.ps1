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
# Setup makes Windows re-check permissions across the whole drive the games are on. The runner's C: takes many minutes, so
# use its nearly empty D: instead when there is one.
$gameRoot = if (Test-Path 'D:\') { 'D:\TokenVault' } else { "$env:SystemDrive\TokenVault" }
$env:TOKENVAULT_GAME_ROOT = $gameRoot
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
    # Out of the way, or its tooltip ends up in the pictures.
    $area = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point (($area.Right - 1), ($area.Bottom - 1))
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

function Get-Instances { @(Get-Content (Join-Path $env:LOCALAPPDATA 'TokenVault\Data\instances.json') -Raw | ConvertFrom-Json) }

# Windows re-checks permissions across the whole drive during setup, which takes a while on a CI runner.
function Wait-Setup {
    $unfinished = New-Object System.Windows.Automation.PropertyCondition ($A::NameProperty, 'Vault: Finish setup. Needed before you play')
    for ($i = 0; $i -lt 240; $i++) {
        if (-not $script:window.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $unfinished)) { Write-Host "Sandbox setup finished after about $i s."; return }
        Start-Sleep -Seconds 1
    }
    throw 'The sandbox setup did not finish within 4 minutes.'
}

function Set-Setting([hashtable]$Values) {
    $config = Join-Path $env:LOCALAPPDATA 'TokenVault\Data\config.json'
    $json = Get-Content $config -Raw | ConvertFrom-Json
    foreach ($key in $Values.Keys) { $json | Add-Member -NotePropertyName $key -NotePropertyValue $Values[$key] -Force }
    $json | ConvertTo-Json -Depth 10 | Set-Content $config -Encoding utf8
}

function Stop-App {
    $script:proc.Refresh()
    if ($script:proc.HasExited) { Show-Crash; throw "Token Vault exited during the run (code $($script:proc.ExitCode))." }
    Stop-Process -Id $script:proc.Id -Force
    Start-Sleep -Seconds 2
}

# A library like a regular player's: a few instances, played at different times, with small harmless mods in them.
function Add-SampleLibrary {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $now = [DateTimeOffset]::UtcNow
    $samples = @(
        @{ Name = 'Survival with friends'; Loader = 'fabric'; Hours = 3; Mods = 14; Pinned = $true; Minutes = 2540 }
        @{ Name = 'Create workshop'; Loader = 'neoforge'; Hours = 30; Mods = 23; Pinned = $false; Minutes = 1130 }
        @{ Name = 'Plain vanilla'; Loader = 'vanilla'; Hours = 200; Mods = 0; Pinned = $false; Minutes = 45 }
        @{ Name = 'Mod testing'; Loader = 'quilt'; Hours = 0; Mods = 5; Pinned = $false; Minutes = 0 })
    $list = [System.Collections.Generic.List[object]]::new()
    Get-Instances | ForEach-Object { $list.Add($_) }
    foreach ($s in $samples) {
        $id = [Guid]::NewGuid().ToString('N')
        $entry = [ordered]@{ Id = $id; PlayedMinutes = $s.Minutes; Name = $s.Name; Folder = ''; Pinned = $s.Pinned; Source = 'New'; MinecraftVersion = $list[0].MinecraftVersion; Loader = $s.Loader; Missing = @() }
        if ($s.Hours) { $entry.LastPlayed = $now.AddHours(-$s.Hours).ToString('o') }
        $list.Add([pscustomobject]$entry)
        $mods = Join-Path $gameRoot "Instances\$id\mods"
        New-Item -ItemType Directory -Force $mods | Out-Null
        for ($n = 1; $n -le $s.Mods; $n++) {
            $zip = [System.IO.Compression.ZipFile]::Open((Join-Path $mods "sample-$n.jar"), 'Create')
            $writer = New-Object System.IO.StreamWriter ($zip.CreateEntry('fabric.mod.json').Open())
            $writer.Write("{`"schemaVersion`":1,`"id`":`"sample$n`",`"version`":`"1.0.0`",`"name`":`"Sample $n`"}")
            $writer.Dispose(); $zip.Dispose()
        }
    }
    ConvertTo-Json -InputObject $list.ToArray() -Depth 10 | Set-Content (Join-Path $env:LOCALAPPDATA 'TokenVault\Data\instances.json') -Encoding utf8
}

function Step([string]$What, [scriptblock]$Action) {
    try { & $Action } catch { $failures.Add("${What}: $($_.Exception.Message)"); Write-Host "::warning::${What}: $($_.Exception.Message)" }
}
# The question before joining a server, with made-up servers (no game or account behind it). Also checks that Join can't be
# pressed right away, and that the answer is the button that was pressed.
function Show-JoinPrompt([string]$Kind, [string]$Theme, [string]$Shot, [string]$Answer = 'Block') {
    $script:proc = Start-Process -FilePath $Exe -ArgumentList '--preview-join', $Kind, $Theme -PassThru
    [void]$script:proc.Handle # keeps the exit code readable
    for ($i = 0; $i -lt 300 -and $script:proc.MainWindowHandle -eq 0; $i++) {
        if ($script:proc.HasExited) { throw "The join prompt closed by itself (code $($script:proc.ExitCode))." }
        Start-Sleep -Milliseconds 100; $script:proc.Refresh()
    }
    $script:window = $A::FromHandle($script:proc.MainWindowHandle)
    [Win]::SetForegroundWindow($script:proc.MainWindowHandle) | Out-Null
    $join = Find-Control 'Join'
    $early = $join.Current.IsEnabled
    for ($i = 0; $i -lt 50 -and -not $join.Current.IsEnabled; $i++) { Start-Sleep -Milliseconds 100 }
    $ready = $join.Current.IsEnabled
    Save-Shot $Shot
    Invoke-Control $Answer -Wait 0
    if (-not $script:proc.WaitForExit(5000)) { $script:proc.Kill(); throw "$Answer didn't close the join prompt." }
    if ($early) { throw 'Join could be pressed as soon as the prompt appeared.' }
    if (-not $ready) { throw 'Join never became available.' }
    $expected = if ($Answer -eq 'Join') { 11 } else { 10 }
    if ($script:proc.ExitCode -ne $expected) { throw "$Answer gave code $($script:proc.ExitCode) instead of $expected." }
}
Step 'join new'   { Show-JoinPrompt 'new' 'dark' '26-join-new' 'Join' }
Step 'join known' { Show-JoinPrompt 'known' 'dark' '27-join-known' }
Step 'join home'  { Show-JoinPrompt 'home' 'dark' '28-join-home-network' }
Step 'join long'  { Show-JoinPrompt 'long' 'dark' '29-join-long-address' }
Step 'join light' { Show-JoinPrompt 'new' 'light' '30-join-light' }

# ---- Dark theme (the default, whatever Windows uses), first run
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' AppsUseLightTheme 1 -Type DWord -Force
Start-App
Step 'first run' { Save-Shot '01-first-run' }
Step 'home'      { Invoke-Control "Let's play" -Wait 2500; Save-Shot '00-home-first' }
Step 'mods'      { Invoke-Control "Open $((Get-Instances)[0].Name)"; Save-Shot '02-mods' }
Step 'find mods' { Invoke-Control 'Find mods' 'RadioButton' -Wait 6000; Save-Shot '03-find-mods' }  # popular mods, from Modrinth
Step 'search'    { Set-Text 'Search Modrinth' 'minimap' -Wait 5000; Save-Shot '04-search' }
Step 'servers'   { Invoke-Control 'Servers' 'RadioButton'; Set-Text 'Server address' 'mc.hypixel.net' -Wait 300; Invoke-Control 'Add server' -Wait 5000; Save-Shot '05-servers' }
Step 'share'     { Invoke-Control 'Share' 'RadioButton'; Save-Shot '12-share' }
Step 'code'      { Invoke-Control 'I have a code' 'RadioButton'; Set-Text "Friend's code" 'TV1-00000-00000-00000-00000-0000' -Wait 500; Save-Shot '14-friend-code' }
Step 'menu'      { Invoke-Control 'Mods' 'RadioButton'; Invoke-Control 'More actions' -Wait 800; Save-Shot '13-instance-menu'; [System.Windows.Forms.SendKeys]::SendWait('{ESC}'); Start-Sleep -Milliseconds 500 }
Step 'settings'  { Invoke-Control 'Settings'; Save-Shot '06-settings' }
Step 'safety'    { Invoke-Control 'Account & safety' 'RadioButton'; Save-Shot '20-settings-safety' }
Step 'advanced'  { Invoke-Control 'Advanced' 'RadioButton'; Save-Shot '21-settings-advanced' }
Step 'reopen'    { Invoke-Control 'Home'; Invoke-Control "Open $((Get-Instances)[0].Name)" }
Step 'play'      {
    Invoke-Control 'Play' -Wait 2000
    Save-Shot '07-setup-prompt'
    Invoke-Control 'Continue' -Wait 3000   # runs the one-time setup (no UAC prompt on CI runners), then starts downloading
    Save-Shot '19-setting-up'
    Wait-Setup
    Start-Sleep -Seconds 3
    Save-Shot '08-launching'
}
Step 'stop'      { Invoke-Control 'Stop' -Wait 2500 }
Stop-App

# ---- A returning player with a few instances
Add-SampleLibrary
Set-Setting @{ Servers = @(
    @{ Name = 'Hypixel'; Host = 'mc.hypixel.net'; Port = 25565 }
    @{ Name = 'CubeCraft'; Host = 'play.cubecraft.net'; Port = 25565 }
    @{ Name = 'Friends SMP'; Host = 'smp.example.com'; Port = 25565 }) }
# Stands in for a saved sign-in: the app only looks at whether the file exists until Play is pressed. Not a real login.
Set-Content (Join-Path $env:LOCALAPPDATA 'TokenVault\Data\vault.bin') 'screenshot placeholder'
Start-App
Step 'home'       { Start-Sleep -Seconds 8; Save-Shot '15-home' }
Step 'open'       { Invoke-Control 'Open Create workshop'; Save-Shot '16-opened-from-home' }
Step 'setup done' { if (-not (Test-Path "$gameRoot\Run")) { throw 'The game folders were not created.' } }
Step 'back'       { Invoke-Control 'Home'; [void](Find-Control 'Open Create workshop') }
Step 'account'    { Invoke-Control 'Settings'; Invoke-Control 'Account & safety' 'RadioButton'; Save-Shot '22-settings-signed-in' }
Step 'activity'   { Invoke-Control 'Activity' 'RadioButton'; Save-Shot '24-settings-activity' }
Step 'log'        { Invoke-Control 'Home'; [System.Windows.Forms.SendKeys]::SendWait('^l'); Start-Sleep -Seconds 1; Save-Shot '25-settings-log' }
Stop-App

# ---- The same in the smallest window
Set-Setting @{ WindowWidth = 860; WindowHeight = 600; WindowMaximized = $false }
Start-App
Step 'home-small' { Start-Sleep -Seconds 5; Save-Shot '17-home-small' }
Step 'settings-small' { Invoke-Control 'Settings'; Save-Shot '23-settings-small' }
Stop-App

# ---- Light theme (chosen in Settings)
Set-Setting @{ Theme = 'light'; WindowWidth = 0; WindowHeight = 0 }
Start-App
Step 'home-light'       { Start-Sleep -Seconds 5; Save-Shot '18-home-light' }
Step 'mods-light'       { Invoke-Control 'Open Survival with friends' -Wait 3000; Save-Shot '09-mods-light' }
Step 'find-mods-light'  { Invoke-Control 'Find mods' 'RadioButton' -Wait 6000; Save-Shot '10-find-mods-light' }
Step 'settings-light'   { Invoke-Control 'Settings'; Save-Shot '11-settings-light' }
Stop-App

if ($failures.Count -gt 0) { Write-Host "Steps that didn't work:"; $failures | ForEach-Object { Write-Host "  $_" } }