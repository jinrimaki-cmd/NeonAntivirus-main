[Setup]
AppName=Neon Security Suite v3.0 (Free)
AppVersion=3.0.0
DefaultDirName={autopf}\NeonSecuritySuite
DefaultGroupName=Neon Security Suite
OutputDir=OutputInstaller
OutputBaseFilename=NeonSecurity_Setup_Free
SourceDir=.
SetupIconFile={#SourcePath}\neon_icon.ico
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "dist\main\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "config\license_free.json"; DestDir: "{app}"; DestName: "license.json"; Flags: ignoreversion

[Icons]
Name: "{group}\Neon Security Suite"; Filename: "{app}\main.exe"; IconFilename: "{app}\main.exe"
Name: "{autodesktop}\Neon Security Suite"; Filename: "{app}\main.exe"; IconFilename: "{app}\main.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Criar atalho no Ambiente de Trabalho"; GroupDescription: "Atalhos adicionais:"

[Run]
Filename: "{app}\main.exe"; Description: "Abrir Neon Security Suite"; Flags: nowait postinstall skipifsilent