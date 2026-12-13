# Run this script from PowerShell before starting the MCP host in that shell.
$ErrorActionPreference = 'Stop'
$root = Join-Path (Split-Path -Parent $PSScriptRoot) '.local'
$cache = Join-Path $root 'upstream'
$homeDir = Join-Path $root 'ghidra-6.2.6'
New-Item -ItemType Directory -Force -Path $cache,$homeDir | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Install-DecompilerArchive($fileName, $url, $expected, $pattern) {
    $file = Join-Path $cache $fileName
    if (!(Test-Path -LiteralPath $file) -or (Get-FileHash -LiteralPath $file).Hash -ne $expected) {
        $download = "$file.part"
        for ($attempt = 1; $attempt -le 5; ++$attempt) {
            try {
                Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $download -TimeoutSec 120
                break
            } catch {
                if ($attempt -eq 5) { throw }
                Start-Sleep -Seconds 1
            }
        }
        if ((Get-FileHash -LiteralPath $download).Hash -ne $expected) { throw "SHA256 mismatch for $fileName" }
        Move-Item -LiteralPath $download -Destination $file -Force
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($file)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -cnotmatch $pattern) { continue }
            $target = Join-Path $homeDir $entry.FullName
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$target,$true)
        }
    } finally { $zip.Dispose() }
}

Install-DecompilerArchive 'r2.zip' 'https://github.com/radareorg/radare2/releases/download/6.2.6/radare2-6.2.6-w64.zip' 'c648e354dd584b14ba31d0244feb338c7506eb5b55b8cb4f09b06ee0507de54f' '^radare2-6\.2\.6-w64/bin/(radare2\.exe|r_[a-z0-9_]+\.dll)$'
Install-DecompilerArchive 'plugin.zip' 'https://github.com/radareorg/r2ghidra/releases/download/6.2.6/r2ghidra-6.2.6-windows-x86-64.zip' '80fb4fb2c5112974945f4872f9f5e683041c45b943853350a43d5d92f874f5fa' '^plugins/(core_r2ghidra\.dll|r2ghidra_sleigh/x86[-a-zA-Z0-9]*\.(sla|ldefs|cspec|pspec))$'
$env:PK_GHIDRA_HOME = $homeDir
Write-Host "PK_GHIDRA_HOME=$homeDir"
