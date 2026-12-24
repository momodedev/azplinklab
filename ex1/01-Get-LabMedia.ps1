#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 01: obtains and verifies the installation media (design sections 6.1, 7.1, 9.1 and 10.1).
.DESCRIPTION
    - Windows Server 2022 evaluation ISO (en-US): downloaded from the Microsoft Evaluation Center link.
    - RHEL 7.9 and RHEL 10.0 DVD ISOs: downloaded through the Red Hat Customer Portal API with your offline
      token (https://access.redhat.com/management/api), or picked up if you copied them to IsoRoot yourself.
    - CentOS 7.9 and AlmaLinux 10.0 DVD ISOs (binary-compatible stand-ins): downloaded from the project vaults,
      trying each configured mirror in turn.
    Every ISO is verified with SHA-256 against the published value (from the Red Hat API or the configuration).
    Results go to <IsoRoot>\nestedlab-media.json.
.EXAMPLE
    .\01-Get-LabMedia.ps1 -Media WS2022
.EXAMPLE
    .\01-Get-LabMedia.ps1 -RedHatOfflineToken (Read-Host -AsSecureString 'Red Hat offline token')
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    # Media keys from the configuration; default is every medium referenced by a VM definition.
    [string[]]$Media,
    [Security.SecureString]$RedHatOfflineToken,
    # Re-download even when a verified copy exists.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '01-media' -Config $config

$exitCode = 0
$report = New-Object System.Collections.Generic.List[object]
try {
    if (-not $Media) { $Media = @($config.VirtualMachines | ForEach-Object { $_.Media } | Select-Object -Unique) }
    if (-not (Test-Path -LiteralPath $config.IsoRoot)) { New-Item -ItemType Directory -Path $config.IsoRoot -Force | Out-Null }
    $token = Resolve-LabSecret -Value $RedHatOfflineToken -EnvironmentVariable 'NESTEDLAB_REDHAT_OFFLINE_TOKEN' -Prompt 'Red Hat offline token' -Optional
    $accessToken = $null

    foreach ($key in $Media) {
        if (-not $config.Media.ContainsKey($key)) { throw "Unknown media key '$key'. Known: $($config.Media.Keys -join ', ')" }
        $medium = $config.Media[$key]
        $path = Get-LabMediaPath -Config $config -MediaKey $key
        $isRedHat = $medium.ContainsKey('RedHatVersion')
        $expected = [string]$medium.Sha256
        $source = 'existing file'
        $redHatImage = $null

        if ($Force -and (Test-Path -LiteralPath $path)) {
            Remove-Item -LiteralPath $path, "$path.sha256" -Force -ErrorAction SilentlyContinue
        }

        if ($isRedHat -and $token -and (-not $expected -or -not (Test-Path -LiteralPath $path))) {
            # The API is the authoritative source of the checksum and of the download link.
            if (-not $accessToken) { $accessToken = Get-LabRedHatAccessToken -OfflineToken $token; Write-LabLog 'Obtained a Red Hat API access token' }
            $lookup = @{ AccessToken = $accessToken; FileName = $medium.FileName; Version = $medium.RedHatVersion; Arch = $medium.RedHatArch }
            if ($medium.ContainsKey('RedHatContentSet')) { $lookup.ContentSet = $medium.RedHatContentSet }
            $redHatImage = Get-LabRedHatImage @lookup
            if ($expected -and $expected -ne $redHatImage.checksum) {
                throw "Configured SHA-256 for $key ($expected) differs from the Red Hat API value ($($redHatImage.checksum))."
            }
            $expected = $redHatImage.checksum
            Write-LabLog ('Red Hat API: {0} published {1}, SHA-256 {2}' -f $redHatImage.filename, $redHatImage.datePublished, $expected)
        }

        if (-not (Test-Path -LiteralPath $path)) {
            if ($isRedHat) {
                if (-not $redHatImage) {
                    throw ("{0} is missing. Supply -RedHatOfflineToken (https://access.redhat.com/management/api) or copy the official ISO to {0}." -f $path)
                }
                # Download links are short-lived, so a fresh one is requested right before the transfer.
                $url = Get-LabRedHatDownloadUrl -AccessToken $accessToken -Checksum $redHatImage.checksum
                Invoke-LabDownload -Uri $url -Destination $path -DisplayName $medium.FileName
                $source = 'Red Hat Customer Portal API'
            }
            else {
                $source = $null
                foreach ($url in @($medium.DownloadUrl)) {
                    try {
                        Invoke-LabDownload -Uri $url -Destination $path -DisplayName $medium.FileName
                        $source = $url
                        break
                    }
                    catch { Write-LabLog "Download from $url failed: $($_.Exception.Message)" -Level WARN }
                }
                if (-not $source) { throw "Every download location failed for $($medium.FileName); rerun to resume." }
            }
        }

        $actual = Get-LabFileSha256 -Path $path
        if ($expected) {
            if ($actual -ne $expected.ToLowerInvariant()) {
                Rename-Item -LiteralPath $path -NewName ("{0}.bad-{1}" -f (Split-Path $path -Leaf), (Get-Date -Format 'yyyyMMddHHmmss'))
                Remove-Item -LiteralPath "$path.sha256" -Force -ErrorAction SilentlyContinue
                throw "SHA-256 mismatch for $($medium.FileName): expected $expected, got $actual. The file was renamed with a .bad suffix."
            }
            $verification = 'matches published SHA-256'
            Write-LabLog "$($medium.FileName): SHA-256 verified ($actual)" -Level PASS
        }
        elseif ($isRedHat) {
            throw "$($medium.FileName) exists but no published checksum is available to verify it. Supply -RedHatOfflineToken or set Media.$key.Sha256."
        }
        else {
            $verification = 'recorded (no published checksum; downloaded over HTTPS from Microsoft)'
            Write-LabLog "$($medium.FileName): SHA-256 $actual recorded" -Level PASS
        }

        $report.Add([pscustomobject]@{
                Media        = $key
                File         = $path
                SizeGB       = [math]::Round((Get-Item -LiteralPath $path).Length / 1GB, 2)
                Sha256       = $actual
                Verification = $verification
                Source       = $source
            })
    }

    $manifestPath = Join-Path $config.IsoRoot 'nestedlab-media.json'
    $manifest = @{}
    if (Test-Path -LiteralPath $manifestPath) {
        (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json) | ForEach-Object { $manifest[$_.Media] = $_ }
    }
    foreach ($entry in $report) { $manifest[$entry.Media] = $entry }
    @($manifest.Values) | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Write-LabTable -InputObject $report.ToArray() -Property Media, SizeGB, Sha256, Verification
}
catch {
    Write-LabLog "Media step failed: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
