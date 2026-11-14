$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

# Rien n'est installe globalement. Un .venv 3.11 existant peut etre reutilise.
$venvReady = $false
if (Test-Path -LiteralPath '.venv\Scripts\python.exe') {
    & .\.venv\Scripts\python.exe -c "import sys; assert sys.version_info[:2] == (3, 11)" 2>$null
    $venvReady = $LASTEXITCODE -eq 0
}
$pythonCmd = Get-Command py -ErrorAction SilentlyContinue
if (-not $venvReady -and $pythonCmd) {
    & py -3.11 -c "import sys; assert sys.version_info[:2] == (3, 11)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        & py -3.11 -m venv .venv
        $venvReady = $LASTEXITCODE -eq 0
    } else {
        $pythonCmd = $null
    }
}
if (-not $venvReady) {
    & python -c "import sys; assert sys.version_info[:2] == (3, 11), 'Python 3.11 requis'"
    if ($LASTEXITCODE -ne 0) { throw 'Installez Python 3.11 puis relancez ce script.' }
    & python -m venv .venv
}
if ($LASTEXITCODE -ne 0) { throw 'Creation de .venv impossible.' }
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Installation des dependances echouee.' }
& .\.venv\Scripts\python.exe -m scripts.bootstrap
if ($LASTEXITCODE -ne 0) { throw 'Preparation des donnees ou du modele echouee.' }
Write-Host 'Pret. Double-cliquez sur Lancer_CloudTrail_Sentinel.bat.'
