$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'MSVC x64 tools required' }
$tools = Get-ChildItem "$vs\VC\Tools\MSVC" -Directory | Sort-Object Name -Descending | Select-Object -First 1
$compiler = Join-Path $tools.FullName 'bin\Hostx64\x64\cl.exe'
New-Item -ItemType Directory -Force .local | Out-Null
& $compiler /nologo /GS- /O2 /Fo.local/scenario.obj /Fe.local/scenario.exe tests/scenario.c /link /nodefaultlib /entry:scenario /subsystem:console /incremental:no
if ($LASTEXITCODE) { throw 'MSVC failed' }
