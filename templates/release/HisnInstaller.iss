; HISN Dual-Flavor Inno Setup Template (ClientProtected vs OwnerUnprotected)
; NEVER include *_LicenseVault, private_key*, or LicenseManager in the Client installer!

#ifndef MyAppName
  #define MyAppName "MyProduct"
#endif
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#ifndef MyAppPublisher
  #define MyAppPublisher "Ahmad Ibrahim"
#endif
#ifndef MyFlavor
  #define MyFlavor "Client_Protected"
#endif
#ifndef MyAppId
  #define MyAppId "{{REPLACE-WITH-UNIQUE-GUID-PER-FLAVOR}}"
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
Compression=lzma2/ultra64
SolidCompression=yes
OutputDir={#OutputDir}
OutputBaseFileName={#MyAppName}_{#MyFlavor}_Setup_v{#MyAppVersion}
UninstallDisplayIcon={app}\{#MyAppName}.exe

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\{#MyAppName}.exe"; DestDir: "{app}"; Flags: ignoreversion
; Add only explicitly required runtime DLLs/data_secure here — NEVER *.hisnvault, private_key*, or LicenseManager!

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppName}.exe"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppName}.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppName}.exe"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
