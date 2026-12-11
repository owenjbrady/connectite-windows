# Puts Connectite on the desktop and in the Start menu. Does not need an administrator.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here "connectite.py"
if (-not (Test-Path $script)) {
    throw "connectite.py was not found next to install.ps1."
}
$pythonw = Join-Path $env:ProgramFiles "Python315\pythonw.exe"
if (-not (Test-Path $pythonw)) {
    $python = & py -3 -c "import sys; print(sys.executable)"
    $pythonw = Join-Path (Split-Path -Parent $python) "pythonw.exe"
}
if (-not (Test-Path $pythonw)) {
    throw "pythonw.exe was not found. Install Python 3 from python.org and try again."
}
$shell = New-Object -ComObject WScript.Shell
foreach ($folder in @(
    [Environment]::GetFolderPath("Desktop"),
    (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
)) {
    $link = $shell.CreateShortcut((Join-Path $folder "Connectite.lnk"))
    $link.TargetPath = $pythonw
    $link.Arguments = "`"$script`""
    $link.WorkingDirectory = $here
    $link.Description = "Connectite for Windows"
    $link.WindowStyle = 7
    $link.Save()
}
Write-Output "Connectite shortcuts are on the desktop and in the Start menu."
