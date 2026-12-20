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
AppMutex=Local\QuickDrop.Windows.SingleInstance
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

[Run]
Filename: "{app}\quickdrop-win.exe"; Description: "{cm:LaunchProgram,QuickDrop}"; Flags: nowait postinstall skipifsilent

[Code]
procedure StopRunningQuickDrop;
var
  ResultCode: Integer;
begin
  if Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM quickdrop-win.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Log('Stopped quickdrop-win.exe (exit code ' + IntToStr(ResultCode) + ')');
    if ResultCode = 0 then
      Sleep(300);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningQuickDrop;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\*\shell\QuickDropSend');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  SendToPath: string;
begin
  if CurStep = ssPostInstall then
  begin
    if not WizardIsTaskSelected('explorersend') then
    begin
      RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\*\shell\QuickDropSend');
    end
    else
    begin
      SendToPath := ExpandConstant('{userappdata}\Microsoft\Windows\SendTo\QuickDrop.lnk');
      if not FileExists(SendToPath) then
      begin
        Log('Explorer integration check failed: missing SendTo shortcut (' + SendToPath + ')');
        if not WizardSilent then
          MsgBox(
            'Setup could not verify the "Send with QuickDrop" SendTo shortcut.' + #13#10 + #13#10 +
            'Re-run QuickDrop Setup with Explorer integration checked, or launch QuickDrop once to register it.',
            mbInformation, MB_OK
          );
      end;
    end;
  end;
end;

