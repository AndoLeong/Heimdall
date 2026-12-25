# Host wrapper for Windows PowerShell 5.1+.
# Mounts the target folder read-only and persists cache in the heimdall-cache volume.
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Remaining
)

$ErrorActionPreference = "Stop"

function Show-Usage {
    Write-Host @"
Usage: .\scan.ps1 [TARGET_DIR] [heimdall scan flags...]

Mounts TARGET_DIR (default: current directory) read-only at /src, attaches the
named Docker volume heimdall-cache at /cache, and writes reports to .\heimdall-out
(or `$env:HEIMDALL_OUT).

Examples:
  .\scan.ps1
  .\scan.ps1 C:\src\project --pull-base-images
  .\scan.ps1 . --fetch-downloads
  .\scan.ps1 . rescan-sbom .\heimdall-out\sbom.cdx.json
"@
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Image = $env:HEIMDALL_IMAGE
if (-not $Image) { $Image = "heimdall:local" }
$Volume = $env:HEIMDALL_CACHE_VOLUME
if (-not $Volume) { $Volume = "heimdall-cache" }

$ArgsList = @()
if ($Remaining) { $ArgsList = @($Remaining) }

if ($ArgsList.Count -gt 0 -and ($ArgsList[0] -eq "-h" -or $ArgsList[0] -eq "--help")) {
    Show-Usage
    exit 0
}

$Target = "."
if ($ArgsList.Count -gt 0) {
    $First = $ArgsList[0]
    if (-not $First.StartsWith("-") -and $First -ne "scan" -and $First -ne "rescan-sbom") {
        $Target = $First
        if ($ArgsList.Count -gt 1) {
            $ArgsList = $ArgsList[1..($ArgsList.Count - 1)]
        } else {
            $ArgsList = @()
        }
    }
}

if (-not (Test-Path -LiteralPath $Target -PathType Container)) {
    Write-Error "scan.ps1: target directory not found: $Target"
    exit 2
}

$TargetAbs = (Resolve-Path -LiteralPath $Target).Path
$OutDir = $env:HEIMDALL_OUT
if (-not $OutDir) { $OutDir = Join-Path (Get-Location).Path "heimdall-out" }
if (-not (Test-Path -LiteralPath $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}
$OutAbs = (Resolve-Path -LiteralPath $OutDir).Path
# Docker Desktop bind mounts are typically writable; keep the directory present and usable.

docker image inspect $Image 1>$null 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "scan.ps1: building $Image from $Root"
    docker build -t $Image $Root
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

docker volume create $Volume | Out-Null

$DockerArgs = @(
    "run", "--rm",
    "--mount", "type=bind,src=$TargetAbs,dst=/src,readonly",
    "--mount", "type=volume,src=$Volume,dst=/cache",
    "--mount", "type=bind,src=$OutAbs,dst=/out"
)

$Cmd = @("scan")
if ($ArgsList.Count -gt 0 -and $ArgsList[0] -eq "rescan-sbom") {
    $SbomHost = Join-Path $OutAbs "sbom.cdx.json"
    if ($ArgsList.Count -gt 1) { $SbomHost = $ArgsList[1] }
    if (-not (Test-Path -LiteralPath $SbomHost -PathType Leaf)) {
        Write-Error "scan.ps1: SBOM not found: $SbomHost"
        exit 2
    }
    $SbomAbs = (Resolve-Path -LiteralPath $SbomHost).Path
    $SbomDir = Split-Path -Parent $SbomAbs
    $SbomBase = Split-Path -Leaf $SbomAbs
    $DockerArgs += @("--mount", "type=bind,src=$SbomDir,dst=/sbom,readonly")
    $Cmd = @("rescan-sbom", "/sbom/$SbomBase")
} else {
    if ($ArgsList.Count -gt 0 -and $ArgsList[0] -eq "scan") {
        if ($ArgsList.Count -gt 1) {
            $ArgsList = $ArgsList[1..($ArgsList.Count - 1)]
        } else {
            $ArgsList = @()
        }
    }
    if ($ArgsList.Count -gt 0) {
        $Cmd = @("scan") + $ArgsList
    }
}

& docker @DockerArgs $Image @Cmd
exit $LASTEXITCODE
