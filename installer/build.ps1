# Builds Connectite-Setup.exe.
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
    $metaRoot = Join-Path $env:WINDIR "System32\WinMetadata"
    $runtime = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Runtime.dll"
    $foundation = Join-Path $metaRoot "Windows.Foundation.winmd"
    $networking = Join-Path $metaRoot "Windows.Networking.winmd"
    if ((Test-Path $runtime) -and (Test-Path $foundation) -and (Test-Path $networking)) {
        $awaitCs = Join-Path $env:TEMP ("ConnectiteAwait-" + [guid]::NewGuid().ToString("N") + ".cs")
        try {
            $winnetText = Get-Content -LiteralPath (Join-Path $root "winnet.py") -Raw -Encoding UTF8
            $start = $winnetText.IndexOf("using System;")
            $end = $winnetText.IndexOf("'@", $start)
            if ($start -lt 0 -or $end -le $start) {
                throw "Could not extract ConnectiteAwait source from winnet.py."
            }
            $winnetText.Substring($start, $end - $start).TrimEnd() | Set-Content -LiteralPath $awaitCs -Encoding UTF8
            $awaitDll = Join-Path $stage "ConnectiteAwait.dll"
            & $csc /nologo /target:library "/out:$awaitDll" "/r:$runtime" "/r:$foundation" "/r:$networking" $awaitCs
            if ($LASTEXITCODE -ne 0) {
                throw "ConnectiteAwait.dll did not compile."
            }
        }
        finally {
            if (Test-Path $awaitCs) { Remove-Item $awaitCs -Force }
        }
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

