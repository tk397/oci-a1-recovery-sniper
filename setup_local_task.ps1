param(
    [switch]$Uninstall,
    [switch]$Status,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'

$TaskName = 'OCI-A1-Recovery-Sniper'
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RepoRoot '.venv'
$VenvPython = Join-Path $VenvDir 'Scripts\python.exe'
$VenvPip = Join-Path $VenvDir 'Scripts\pip.exe'
$EnvLocal = Join-Path $RepoRoot '.env.local'
$RunScript = Join-Path $RepoRoot 'run_local.ps1'
$StatusJson = Join-Path $RepoRoot 'logs\status.json'

if ($Status) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-Output "Task '$TaskName' is not registered."
    } else {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName
        Write-Output "Task: $TaskName | State: $($task.State) | LastRun: $($info.LastRunTime) | LastResult: $($info.LastTaskResult)"
    }
    if (Test-Path $StatusJson) {
        Write-Output "--- logs/status.json ---"
        Get-Content $StatusJson -Raw
    } else {
        Write-Output "No logs/status.json yet."
    }
    exit 0
}

if ($Uninstall) {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Output "Removed scheduled task '$TaskName'."
    } else {
        Write-Output "Task '$TaskName' was not registered."
    }
    exit 0
}

# 1. Locate Python 3.12 (avoid Windows Store alias)
$pyExe = $null
foreach ($candidate in @(
    "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
    "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
    "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe"
)) {
    if (Test-Path $candidate) { $pyExe = $candidate; break }
}
if (-not $pyExe) {
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $pyExe = (& $pyLauncher.Source -3.12 -c "import sys; print(sys.executable)" 2>$null).Trim()
    }
}
if (-not $pyExe -or -not (Test-Path $pyExe)) {
    throw "Could not find a suitable Python 3.11+ installation."
}
Write-Output "Using Python: $pyExe"

# 2. Create project-local .venv and install dependencies
if (-not (Test-Path $VenvPython)) {
    Write-Output "Creating virtual environment at $VenvDir..."
    & $pyExe -m venv $VenvDir
}
Write-Output "Installing Python dependencies into .venv..."
& $VenvPip install --quiet -r (Join-Path $RepoRoot 'requirements.txt')

# 3. Generate gitignored .env.local via local OCI CLI if missing
if (-not (Test-Path $EnvLocal)) {
    $ociCfgPath = Join-Path $env:USERPROFILE '.oci\config'
    if (-not (Test-Path $ociCfgPath)) {
        throw "OCI config not found at $ociCfgPath."
    }
    $cfgLines = Get-Content $ociCfgPath
    $tenancy = (($cfgLines | Where-Object { $_ -match '^tenancy\s*=' } | Select-Object -First 1) -replace '^tenancy\s*=\s*', '').Trim()
    if (-not $tenancy) {
        throw "Could not parse tenancy OCID from $ociCfgPath."
    }

    Write-Output "Discovering OCI AD, detached boot volume, public subnet, and SSH keys..."
    $ads = (oci iam availability-domain list --compartment-id $tenancy | ConvertFrom-Json).data
    $adName = $ads[0].name

    $bvs = (oci bv boot-volume list --compartment-id $tenancy --availability-domain $adName --all | ConvertFrom-Json).data |
        Where-Object { $_.'lifecycle-state' -eq 'AVAILABLE' }
    if (-not $bvs) {
        throw "No AVAILABLE boot volume found in $adName."
    }
    $bootVol = ($bvs | Sort-Object 'size-in-gbs' -Descending | Select-Object -First 1).id

    $subnets = (oci network subnet list --compartment-id $tenancy --all | ConvertFrom-Json).data |
        Where-Object { $_.'lifecycle-state' -eq 'AVAILABLE' -and -not $_.'prohibit-public-ip-on-vnic' }
    if (-not $subnets) {
        throw "No AVAILABLE public subnet found."
    }
    $subnetId = ($subnets | Select-Object -First 1).id

    $sshDir = Join-Path $env:USERPROFILE '.ssh'
    $pubKeys = @()
    if (Test-Path $sshDir) {
        Get-ChildItem $sshDir -Filter '*.pub' | Sort-Object Name | ForEach-Object {
            $k = (Get-Content $_.FullName -Raw).Trim()
            if ($k) { $pubKeys += $k }
        }
    }
    if ($pubKeys.Count -eq 0) {
        throw "No SSH public keys (*.pub) found in $sshDir."
    }
    $sshKeysEscaped = ($pubKeys -join '\n')

    $envContent = @(
        "# Auto-generated local config (gitignored - never commit)"
        "OCI_AD=$adName"
        "OCI_BOOT_VOLUME_OCID=$bootVol"
        "OCI_SUBNET_OCID=$subnetId"
        "OCI_SSH_AUTHORIZED_KEYS=$sshKeysEscaped"
        "DISPLAY_NAME=jsmo-a1"
        "RUN_DURATION_SECONDS=0"
        "SENSOR_MIN_SECONDS=20"
        "SENSOR_MAX_SECONDS=25"
        "MIN_LAUNCH_COOLDOWN=120"
        "POLLS_PER_FALLBACK=6"
    ) -join "`n"

    [System.IO.File]::WriteAllText($EnvLocal, $envContent + "`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "Wrote gitignored .env.local (AD=$adName, $($pubKeys.Count) SSH pub keys)."
} else {
    Write-Output "Existing .env.local found; keeping it intact."
}

# 4. Register Windows Scheduled Task
$action = New-ScheduledTaskAction `
    -Execute 'powershell.exe' `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunScript`"" `
    -WorkingDirectory $RepoRoot

$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 2) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Description 'OCI Always Free A1.Flex Recovery Sniper (local background runner with desktop toast alerts)' `
    -Force | Out-Null

Write-Output "Registered scheduled task '$TaskName'."

if (-not $NoStart) {
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 2
    $info = Get-ScheduledTask -TaskName $TaskName
    Write-Output "Task '$TaskName' state: $($info.State)"
}
