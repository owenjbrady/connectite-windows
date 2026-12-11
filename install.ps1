# Installs Connectite for the current user. No administrator password.
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$setup = Join-Path $here "setup.py"
if (-not (Test-Path $setup)) {
    throw "setup.py was not found next to install.ps1."
}
$python = Join-Path $env:ProgramFiles "Python315\python.exe"
if (Test-Path $python) {
    & $python $setup --install
} else {
    & py -3 $setup --install
}
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
