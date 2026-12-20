; Inno Setup 6 script for QuickDrop for Windows (per-user installer, no admin required).
; Build locally with:
;   iscc /DMyAppVersion=1.3.1 installer\quickdrop.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.3.1"
#endif

[Setup]
AppId={{8F3B4A7E-6D21-4B59-9B83-2A6C1F5E4D01}
AppName=QuickDrop for Windows
AppVersion={#MyAppVersion}
AppPublisher=QuickDrop-Win Community
AppPublisherURL=https://github.com/Unknown-Geek/QuickDrop-Win
AppSupportURL=https://github.com/Unknown-Geek/QuickDrop-Win/issues
DefaultDirName={autopf}\QuickDrop
DefaultGroupName=QuickDrop
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=QuickDrop-Setup
SetupIconFile=..\assets\quickdrop.ico
UninstallDisplayIcon={app}\quickdrop-win.exe
LicenseFile=..\LICENSE
InfoAfterFile=AFTER_INSTALL.txt
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
CloseApplicationsFilter=quickdrop-win.exe
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startupicon"; Description: "Start QuickDrop automatically when I sign in to Windows"; GroupDescription: "Startup:"; Flags: unchecked
Name: "explorersend"; Description: "Add ""Send with QuickDrop"" to Explorer context menu (""Show more options"" on Win 11) and SendTo menu"; GroupDescription: "Explorer integration:"

[Files]
Source: "..\target\release\quickdrop-win.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\QuickDrop"; Filename: "{app}\quickdrop-win.exe"; WorkingDir: "{app}"; IconFilename: "{app}\quickdrop-win.exe"; AppUserModelID: "QuickDrop.Windows"; Comment: "QuickDrop for Windows"
Name: "{autodesktop}\QuickDrop"; Filename: "{app}\quickdrop-win.exe"; WorkingDir: "{app}"; IconFilename: "{app}\quickdrop-win.exe"; Tasks: desktopicon
Name: "{userstartup}\QuickDrop"; Filename: "{app}\quickdrop-win.exe"; WorkingDir: "{app}"; IconFilename: "{app}\quickdrop-win.exe"; Tasks: startupicon
Name: "{userappdata}\Microsoft\Windows\SendTo\QuickDrop"; Filename: "{app}\quickdrop-win.exe"; Parameters: "--send"; WorkingDir: "{app}"; IconFilename: "{app}\quickdrop-win.exe"; AppUserModelID: "QuickDrop.Windows"; Comment: "Send with QuickDrop"; Tasks: explorersend

[Registry]
Root: HKCU; Subkey: "Software\QuickDrop"; ValueType: string; ValueName: "DisableExplorerSend"; ValueData: "1"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: not explorersend
Root: HKCU; Subkey: "Software\QuickDrop"; ValueType: none; ValueName: "DisableExplorerSend"; Flags: deletevalue uninsdeletekeyifempty; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend"; ValueType: none; ValueName: ""; Flags: deletevalue uninsdeletekey; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Send with QuickDrop"; Flags: uninsdeletevalue; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\quickdrop-win.exe"; Flags: uninsdeletevalue; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend"; ValueType: string; ValueName: "SubCommands"; ValueData: ""; Flags: uninsdeletevalue; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Single"; Flags: uninsdeletevalue; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend\command"; ValueType: none; Flags: deletekey; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend\shell\00_scan"; ValueType: string; ValueName: "MUIVerb"; ValueData: "Choose Device (Scan)..."; Flags: uninsdeletekey; Tasks: explorersend
Root: HKCU; Subkey: "Software\Classes\*\shell\QuickDropSend\shell\00_scan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\quickdrop-win.exe"" --send ""%1"""; Flags: uninsdeletekey; Tasks: explorersend

[Run]
Filename: "{app}\quickdrop-win.exe"; Description: "{cm:LaunchProgram,QuickDrop}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  CmdVal: string;
  SendToPath: string;
  HasContextMenu: Boolean;
  HasSendTo: Boolean;
  ContextStatus: string;
  SendToStatus: string;
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('explorersend') then
  begin
    HasContextMenu :=
      RegQueryStringValue(HKCU, 'Software\Classes\*\shell\QuickDropSend\shell\00_scan\command', '', CmdVal) and
      (Trim(CmdVal) <> '');
    SendToPath := ExpandConstant('{userappdata}\Microsoft\Windows\SendTo\QuickDrop.lnk');
    HasSendTo := FileExists(SendToPath);

    if (not HasContextMenu) or (not HasSendTo) then
    begin
      if HasContextMenu then
        ContextStatus := '1'
      else
        ContextStatus := '0';
      if HasSendTo then
        SendToStatus := '1'
      else
        SendToStatus := '0';
      Log(
        'Explorer integration check failed: context_menu=' + ContextStatus +
        ', sendto=' + SendToStatus + ' (' + SendToPath + ')'
      );
      if not WizardSilent then
        MsgBox(
          'Setup could not verify the "Send with QuickDrop" Explorer integration.' + #13#10 + #13#10 +
          'Re-run QuickDrop Setup with Explorer integration checked, or launch QuickDrop once to register it.',
          mbInformation, MB_OK
        );
    end;
  end;
end;

