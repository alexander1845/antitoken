; Builds TokenVault-Setup.exe from artifacts\TokenVault (see scripts\Build.ps1). Needs Inno Setup 6.7 or newer.
;   iscc /DAppVersion=1.2.3 installer\TokenVault.iss
; Installs for the current Windows user only: no administrator prompt, and Token Vault can still update itself, because
; its folder stays writable to the player. Worlds, mods and the saved sign-in live elsewhere and are never touched here.
#ifndef AppVersion
  #error Pass the version: /DAppVersion=1.2.3
#endif

[Setup]
; The app looks itself up by this id (InstalledCopy.cs). Never change it: Windows would list a second Token Vault.
AppId={{7E2B9C64-51D8-4B0E-9A37-C6F04D8B12A5}
AppName=Token Vault
AppVersion={#AppVersion}
AppVerName=Token Vault {#AppVersion}
AppPublisher=Token Vault
AppPublisherURL=https://github.com/alexander1845/antitoken
AppSupportURL=https://github.com/alexander1845/antitoken/issues
VersionInfoVersion={#AppVersion}
UninstallDisplayName=Token Vault
UninstallDisplayIcon={app}\TokenVault.exe
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\Token Vault
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; One page: a checkbox and Install.
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
WizardStyle=modern dark
WizardImageFile=side.png
WizardSmallImageFile=logo.png
SetupIconFile=..\src\TokenVault.App\Assets\TokenVault.ico
; The app holds this while it runs, so setup asks to close it instead of failing on a file in use.
AppMutex=TokenVault.App
CloseApplications=no
; The program inside is already compressed; heavier settings only make setup slower.
Compression=lzma2/fast
SolidCompression=yes
OutputDir=..\artifacts\installer
OutputBaseFilename=TokenVault-Setup

[Messages]
SetupWindowTitle=Token Vault Setup
; The only page with this button is the one that starts installing.
ButtonNext=&Install
WizardSelectTasks=Install Token Vault
SelectTasksDesc=Play Minecraft with mods that never see your login.
SelectTasksLabel2=Installs for your Windows account. No administrator needed, and it keeps itself up to date.
FinishedHeadingLabel=Token Vault is ready
FinishedLabel=Find it in the Start menu whenever you want to play.
FinishedLabelNoIcons=Find it in the Start menu whenever you want to play.
ClickFinish=

[Tasks]
Name: desktopicon; Description: "Add a desktop shortcut"

[Files]
Source: "..\artifacts\TokenVault\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{userprograms}\Token Vault"; Filename: "{app}\TokenVault.exe"
Name: "{userdesktop}\Token Vault"; Filename: "{app}\TokenVault.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\TokenVault.exe"; Description: "Open Token Vault"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Left by the app's own updates.
Type: files; Name: "{app}\TokenVault.exe*.old"
Type: filesandordirs; Name: "{localappdata}\TokenVault\Updates"

[Code]
// Worlds are only ever deleted when the player says so; a silent uninstall keeps them.
procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Games, Data: String;
begin
  if Step <> usPostUninstall then Exit;
  Games := ExpandConstant('{sd}\TokenVault');
  Data := ExpandConstant('{localappdata}\TokenVault');
  if not (DirExists(Games) or DirExists(Data)) then Exit;
  if SuppressibleMsgBox('Also delete your worlds, mods and saved sign-in?' + #13#10#13#10 +
      'This permanently deletes everything in ' + Games + ' and ' + Data + '. It can''t be undone.' + #13#10#13#10 +
      'Choose No to keep them for next time.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) <> IDYES then Exit;
  DelTree(Games, True, True, True);
  DelTree(Data, True, True, True);
end;
