$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $repoRoot

$mutexName = 'Global\OCI_A1_Recovery_Sniper'
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)

if (-not $createdNew) {
    Write-Output "OCI A1 Recovery Sniper is already running."
    exit 0
}

try {
    $venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path $venvPython)) {
        throw "Virtual environment not found at $venvPython. Run setup_local_task.ps1 first."
    }

    & $venvPython (Join-Path $repoRoot 'oci_sniper.py') --local
    exit $LASTEXITCODE
}
finally {
    try {
        $mutex.ReleaseMutex()
    }
    catch {}
    $mutex.Dispose()
}
