param(
    [string]$ConfigFile = "wrangler.local.jsonc"
)

$ErrorActionPreference = 'Stop'

$workerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $workerDir
$envLocal = Join-Path $repoRoot '.env.local'
$ociCfgPath = Join-Path $env:USERPROFILE '.oci\config'

if (-not (Test-Path $envLocal)) {
    throw "Missing $envLocal. Run ..\setup_local_task.ps1 first."
}
if (-not (Test-Path $ociCfgPath)) {
    throw "Missing $ociCfgPath."
}

# Parse ~/.oci/config
$ociCfg = @{}
foreach ($line in Get-Content $ociCfgPath) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('[') -or $t.StartsWith('#') -or -not $t.Contains('=')) { continue }
    $parts = $t.Split('=', 2)
    $ociCfg[$parts[0].Trim()] = $parts[1].Trim()
}

$keyFile = $ociCfg['key_file']
if ($keyFile -match '^~') { $keyFile = $keyFile -replace '^~', $env:USERPROFILE }
if (-not (Test-Path $keyFile)) {
    throw "OCI private key not found at $keyFile."
}
$keyPem = Get-Content $keyFile -Raw

# Parse .env.local
$localVars = @{}
foreach ($line in Get-Content $envLocal) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#') -or -not $t.Contains('=')) { continue }
    $parts = $t.Split('=', 2)
    $localVars[$parts[0].Trim()] = $parts[1].Trim()
}

# Generate a strong random STATUS_TOKEN (never printed to console)
$rng = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rng)
$statusToken = [Convert]::ToBase64String($rng).Replace('+', '-').Replace('/', '_').TrimEnd('=')

$secrets = [ordered]@{
    OCI_USER_OCID           = $ociCfg['user']
    OCI_FINGERPRINT         = $ociCfg['fingerprint']
    OCI_TENANCY_OCID        = $ociCfg['tenancy']
    OCI_REGION              = $ociCfg['region']
    OCI_PRIVATE_KEY_PEM     = $keyPem
    OCI_AD                  = $localVars['OCI_AD']
    OCI_BOOT_VOLUME_OCID    = $localVars['OCI_BOOT_VOLUME_OCID']
    OCI_SUBNET_OCID         = $localVars['OCI_SUBNET_OCID']
    OCI_SSH_AUTHORIZED_KEYS = $localVars['OCI_SSH_AUTHORIZED_KEYS']
    DISPLAY_NAME            = $localVars['DISPLAY_NAME']
    STATUS_TOKEN            = $statusToken
}

Set-Location $workerDir

foreach ($name in $secrets.Keys) {
    $val = $secrets[$name]
    if (-not $val) {
        throw "Empty value for secret $name"
    }
    Write-Output "Uploading secret: $name ..."
    $val | npx wrangler secret put $name --config $ConfigFile | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to upload secret $name"
    }
}

$tokenFile = Join-Path $repoRoot 'logs\cf-status-token.txt'
$dashboardFile = Join-Path $repoRoot 'logs\dashboard-url.txt'
$dashboardUrl = "https://oci-sniper-worker.tf-kharabsheh.workers.dev/dashboard?token=$statusToken"
$statusUrl = "https://oci-sniper-worker.tf-kharabsheh.workers.dev/status?token=$statusToken"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $tokenFile) | Out-Null
[System.IO.File]::WriteAllText($tokenFile, $statusToken, (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText($dashboardFile, "Dashboard: $dashboardUrl`nJSON API:  $statusUrl`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output "All encrypted Worker secrets uploaded."
Write-Output "Bookmark your private dashboard URL (also saved in logs/dashboard-url.txt):"
Write-Output "  $dashboardUrl"
Write-Output "JSON status endpoint:"
Write-Output "  $statusUrl"
