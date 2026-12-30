; The Windows installer. scripts/installer.py makes it, from the folder that scripts/package.py has made.
;
; It installs for one user and needs no admin rights. So the app can also replace its own files, which
; is how it updates itself.

#ifndef Version
  #error Use scripts/installer.py
#endif
#define Page "https://github.com/jynxzio5/RustGhidra"
#define Classes "Software\Classes"

[Setup]
AppId=RustGhidra
AppName=RustGhidra
AppVersion={#Version}
AppVerName=RustGhidra {#Version}
AppPublisher=RustGhidra
AppPublisherURL={#Page}
AppSupportURL={#Page}/issues
AppUpdatesURL={#Page}/releases/latest
VersionInfoVersion={#Version}
VersionInfoDescription=Installs RustGhidra
; The version in the list of installed apps has a place of its own, which updates can change.
UninstallDisplayName=RustGhidra
UninstallDisplayIcon={app}\RustGhidra.exe

PrivilegesRequired=lowest
DefaultDirName={autopf}\RustGhidra
DisableProgramGroupPage=yes
SetupArchitecture=x64
MinVersion=10.0
; Whether something is in use is checked below, for the agents too.
CloseApplications=no
; Otherwise the app could not follow some links in folders when the installer starts it.
RedirectionGuard=no
TimeStampsInUTC=yes

Compression=lzma2/max
LZMANumBlockThreads=4
SolidCompression=yes
WizardStyle=modern dynamic
; Our logo, in the sizes for screens at 100, 150 and 250 percent.
WizardImageFile=wizard\side-*.png
WizardImageFileDynamicDark=wizard\side-*.png
WizardImageBackColor=#171c26
WizardImageBackColorDynamicDark=#171c26
WizardSmallImageFile=wizard\corner-*.png
WizardSmallImageFileDynamicDark=wizard\corner-*.png
SetupIconFile=..\crates\app\icon\icon.ico
OutputDir=..\dist

[Messages]
ConfirmUninstall=Uninstall %1? Your projects and settings stay.

[Tasks]
Name: desktop; Description: "Put RustGhidra on the desktop"; Flags: unchecked
Name: openwith; Description: "Add ""Open with RustGhidra"" to the right-click menu of programs"; Flags: unchecked

[InstallDelete]
; Files that the new version no longer has, and an update that was waiting.
Type: filesandordirs; Name: "{app}\engine"; Check: IsInstalled
Type: filesandordirs; Name: "{app}\update"; Check: IsInstalled

[Files]
Source: "..\dist\RustGhidra\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\RustGhidra"; Filename: "{app}\RustGhidra.exe"
Name: "{autodesktop}\RustGhidra"; Filename: "{app}\RustGhidra.exe"; Tasks: desktop

[Registry]
; For the list that "Open with" shows.
Root: HKA; Subkey: "{#Classes}\Applications\RustGhidra.exe"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "RustGhidra"; Flags: uninsdeletekey
Root: HKA; Subkey: "{#Classes}\Applications\RustGhidra.exe\shell\open\command"; ValueType: string; ValueData: """{app}\RustGhidra.exe"" ""%1"""
#dim Endings[6] {"exe", "dll", "sys", "elf", "so", "gpr"}
#define I
#sub OpenWith
Root: HKA; Subkey: "{#Classes}\Applications\RustGhidra.exe\SupportedTypes"; ValueType: string; ValueName: ".{#Endings[I]}"; ValueData: ""
#define Verb Classes + "\SystemFileAssociations\." + Endings[I] + "\shell\RustGhidra"
Root: HKA; Subkey: "{#Verb}"; ValueType: string; ValueData: "Open with RustGhidra"; Flags: uninsdeletekey; Tasks: openwith
Root: HKA; Subkey: "{#Verb}"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\RustGhidra.exe"""; Tasks: openwith
Root: HKA; Subkey: "{#Verb}\command"; ValueType: string; ValueData: """{app}\RustGhidra.exe"" ""%1"""; Tasks: openwith
#endsub
#for {I = 0; I < 6; I++} OpenWith

[Run]
Filename: "{app}\RustGhidra.exe"; Description: "Start RustGhidra"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Updates have brought files that the installer does not know. Projects and settings are elsewhere and stay.
Type: filesandordirs; Name: "{app}\engine"
Type: filesandordirs; Name: "{app}\update"

[Code]
const
  InUse = 'RustGhidra is in use. Close its windows and the AI agents that use it, then try again.';

function IsInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\RustGhidra.exe'));
end;

{ Windows does not move a folder with a file that someone uses. An engine takes a moment to end. }
function IsInUse: Boolean;
var
  Engine: String;
  Tries: Integer;
begin
  Engine := ExpandConstant('{app}\engine');
  Result := IsInstalled and DirExists(Engine);
  Tries := 0;
  while Result and (Tries < 20) do begin
    if RenameFile(Engine, Engine + '.moved') then
      Result := not RenameFile(Engine + '.moved', Engine);
    if Result then
      Sleep(200);
    Tries := Tries + 1;
  end;
end;

{ Updates would fail in a folder that needs admin rights. }
function NextButtonClick(Page: Integer): Boolean;
var
  Folder, Probe: String;
begin
  Result := True;
  if Page <> wpSelectDir then
    exit;
  Folder := WizardDirValue;
  while not DirExists(Folder) and (ExtractFileDir(Folder) <> Folder) do
    Folder := ExtractFileDir(Folder);
  Probe := AddBackslash(Folder) + 'rustghidra-setup.tmp';
  Result := SaveStringToFile(Probe, '', False);
  DeleteFile(Probe);
  if not Result then
    SuppressibleMsgBox('RustGhidra cannot be installed there without admin rights, and could not ' +
      'update itself. Choose another folder.', mbError, MB_OK, IDOK);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  if IsInUse then
    Result := InUse;
end;

function InitializeUninstall: Boolean;
begin
  Result := not IsInUse;
  while not Result do begin
    if SuppressibleMsgBox(InUse, mbError, MB_RETRYCANCEL, IDCANCEL) = IDCANCEL then
      exit;
    Result := not IsInUse;
  end;
end;
