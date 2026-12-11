# Builds dist\Connectite-Setup.exe. The exe carries the app and installs Python when needed.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    throw "The .NET Framework C# compiler was not found."
}
Set-Location $root
$names = & py -3 -c "import setup; print('\n'.join(setup.FILES + ('setup.py',)))"
if ($LASTEXITCODE -ne 0) {
    throw "Could not read the file list from setup.py."
}
$stage = Join-Path $env:TEMP ("connectite-stage-" + [guid]::NewGuid().ToString("N"))
$zip = Join-Path $env:TEMP ("connectite-payload-" + [guid]::NewGuid().ToString("N") + ".zip")
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    foreach ($name in ($names -split "`n")) {
        $name = $name.Trim()
        if (-not $name) { continue }
        $source = Join-Path $root $name
        if (-not (Test-Path $source)) {
            throw "$name was not found."
        }
        Copy-Item $source (Join-Path $stage $name)
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip)
    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Path $dist -Force | Out-Null
    $out = Join-Path $dist "Connectite-Setup.exe"
    $icon = Join-Path $root "connectite.ico"
    $manifest = Join-Path $here "app.manifest"
    $source = Join-Path $here "Setup.cs"
    & $csc /nologo /target:winexe /optimize+ /platform:anycpu `
        /win32icon:$icon `
        /win32manifest:$manifest `
        "/resource:$zip,Payload" `
        /r:System.Windows.Forms.dll `
        /r:System.Drawing.dll `
        /r:System.IO.Compression.dll `
        /r:System.IO.Compression.FileSystem.dll `
        /out:$out `
        $source
    if ($LASTEXITCODE -ne 0) {
        throw "The setup program did not compile."
    }
    Write-Output $out
}
finally {
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    if (Test-Path $zip) { Remove-Item $zip -Force }
}
