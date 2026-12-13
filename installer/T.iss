; T Windows Installer (Inno Setup 6, lzma2/ultra64 solid compression)
; Built via CI:
;   ISCC /DAppVersion=0.2.2 /DSourceDir=..\dist\T /DOutputDir=..\dist installer\T.iss
;
; Upgrading installs over the existing folder using the same AppId while leaving
; %LOCALAPPDATA%\T user settings and subscriptions untouched.

#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\T"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

#define AppName "T"
#define AppExe "T.exe"
#define AppGuid "8F3C9A1E-6D4B-4E2A-9B7F-3C5E8A1D4B20"
#define ProjectUrl "https://github.com/mingseal0-arch/T"

[Setup]
AppId={{{#AppGuid}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=T
AppPublisherURL={#ProjectUrl}
AppSupportURL={#ProjectUrl}
AppUpdatesURL={#ProjectUrl}/releases
AppCopyright=Copyright (C) 2026 T Contributors
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup
VersionInfoCompany=T

PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
#if Ver >= EncodeVer(6, 7, 0)
RedirectionGuard=no
#endif
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
DisableWelcomePage=yes
DisableReadyPage=yes
UsePreviousAppDir=yes
UsePreviousTasks=yes
CloseApplications=no
RestartApplications=no

#if Ver >= EncodeVer(6, 5, 0)
WizardStyle=modern dynamic windows11
#else
WizardStyle=modern
#endif
SetupIconFile=..\assets\orbsi.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}

ShowLanguageDialog=no
LanguageDetectionMethod=uilanguage

OutputDir={#OutputDir}
OutputBaseFilename=T-{#AppVersion}-x64-setup
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
chinesesimplified.RemoveUserData=是否同时删除 T 的本地设置和订阅配置（%LOCALAPPDATA%\T）？%n%n如果之后还会重新安装 T，建议选择“否”予以保留。
english.RemoveUserData=Also delete T local settings and subscriptions (%LOCALAPPDATA%\T)?%n%nChoose No if you plan to reinstall T later.
chinesesimplified.LaunchApp=启动 T
english.LaunchApp=Launch T

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent runasoriginaluser
Filename: "{app}\{#AppExe}"; Flags: nowait skipifnotsilent runasoriginaluser

[Code]
procedure StopRunningT(const Dir: string);
var
  ExePath: string;
  ResultCode: Integer;
begin
  ExePath := AddBackslash(Dir) + '{#AppExe}';
  if FileExists(ExePath) then
  begin
    Exec(ExePath, '--quit', Dir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
  // Stop TUN helper service if installed so sing-box.exe / T-helper.exe release cleanly
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop TTunHelper', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  StopRunningT(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningT(ExpandConstant('{app}'));
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'T');
    if IsAdminInstallMode then
    begin
      Exec(ExpandConstant('{sys}\sc.exe'), 'delete TTunHelper', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if not UninstallSilent then
    begin
      DataDir := ExpandConstant('{localappdata}\T');
      if DirExists(DataDir) then
      begin
        if MsgBox(CustomMessage('RemoveUserData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        begin
          DelTree(DataDir, True, True, True);
        end;
      end;
    end;
  end;
end;
