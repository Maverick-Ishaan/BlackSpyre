; Inno Setup 6 installer script for BlackSpyre TEST build (UNSIGNED — not for public production release).
; Requires Inno Setup 6 (iscc.exe) installed on the build machine.
; Per-user install under %LOCALAPPDATA%\Programs\BlackSpyre (zero Administrator / UAC requirement).

#define MyAppName "BlackSpyre"
#define MyAppVersion "0.3.0"
#define MyAppPublisher "Ishaan Singh"
#define MyAppDescription "Adaptive Cyber Defense Platform"
#define MyAppExeName "BlackSpyre.exe"
#define PortableDir "..\portable-output\BlackSpyre-0.3.0-win-x64-test"

[Setup]
AppId={{8F9C3A4E-6B1D-4E2A-9F57-7B2C1D0E4A88}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion} (Test Build)
AppPublisher={#MyAppPublisher}
AppComments={#MyAppDescription} — Unsigned Test Build
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppDescription}
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
OutputDir=..\installer-output
OutputBaseFilename=BlackSpyreSetup-{#MyAppVersion}-win-x64-test
SetupIconFile=..\desktop\BlackSpyre.Shell\assets\blackspyre.ico
UninstallDisplayName={#MyAppName} {#MyAppVersion} (Test Build)
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
DisableProgramGroupPage=yes

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
; Package ONLY the already-verified portable distribution output.
Source: "{#PortableDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "{#MyAppDescription}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{userdesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "{#MyAppDescription}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName} Protection Center"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\python"
Type: dirifempty; Name: "{app}"

[Code]
const
  WebView2ClientKey = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2Wow64Key = 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function IsWebView2Installed(): Boolean;
var
  Ver: String;
begin
  Result :=
    (RegQueryStringValue(HKLM64, WebView2Wow64Key, 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM64, WebView2ClientKey, 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKCU, WebView2ClientKey, 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0'));
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not IsWebView2Installed() then
  begin
    SuppressibleMsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this device.'#13#10#13#10 +
      'BlackSpyre needs the official Microsoft Edge WebView2 Evergreen Runtime to display ' +
      'its desktop interface. This installer will not download external binaries automatically.'#13#10#13#10 +
      'After setup, install WebView2 from Microsoft:'#13#10 +
      'https://developer.microsoft.com/microsoft-edge/webview2/',
      mbInformation, MB_OK, IDOK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
  Choice: Integer;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent()) then
  begin
    DataDir := ExpandConstant('{localappdata}\BlackSpyre');
    if DirExists(DataDir) then
    begin
      Choice := TaskDialogMsgBox(
        'Keep your BlackSpyre data?',
        'Your security history and settings can be kept if you plan to reinstall or upgrade BlackSpyre.',
        mbInformation,
        MB_YESNO, [
          '&Keep data (recommended)'#13#10'Leave your security history and settings on this device.',
          '&Remove all BlackSpyre data'#13#10'Permanently delete your security history and settings from this device.'
        ],
        0);
      if Choice = IDNO then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
