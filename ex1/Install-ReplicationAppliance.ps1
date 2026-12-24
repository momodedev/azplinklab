#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$PackageSha256
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'LAB-REPLICATION') { throw 'Run only inside LAB-REPLICATION.' }
$root = 'C:\AzureCatalyst'
$zip = Join-Path $root 'DRAppliance.zip'
$config = "$env:ProgramData\Microsoft Azure\Config\appliance.json"
if (!(Test-Path $config)) {
    $os = Get-CimInstance Win32_OperatingSystem
    $installedMemory = (Get-CimInstance Win32_PhysicalMemory | Measure-Object Capacity -Sum).Sum
    if ($os.Caption -notlike '*Windows Server 2022*' -or (Get-WinSystemLocale).Name -notlike 'en-*' -or
        [Environment]::ProcessorCount -lt 8 -or $installedMemory -lt 16GB) {
        throw 'Check Windows Server 2022, English locale, 8 CPUs and 16 GiB RAM.'
    }
    if (Get-WindowsFeature AD-Domain-Services,Hyper-V,Web-Server | Where-Object Installed) {
        throw 'A conflicting role or partial installation exists. Inspect before proceeding.'
    }
    $cache = Get-Volume -DriveLetter F
    if ($cache.FileSystem -ne 'NTFS' -or $cache.SizeRemaining -lt 600GB -or $cache.FileSystemLabel -ne 'ReplCache') {
        throw 'The dedicated F: ReplCache NTFS volume needs at least 600 GiB free.'
    }
    if ((Get-Volume -DriveLetter C).SizeRemaining -lt 20GB) { throw 'Insufficient staging space on C:.' }
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $PackageSha256) { throw 'Package transfer hash mismatch.' }
    $destination = Join-Path $root ('setup-' + [guid]::NewGuid().ToString('N'))
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $destination)
    $installer = Join-Path $destination 'DRAppliance\DRInstaller.ps1'
    $signature = Get-AuthenticodeSignature $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation,') {
        throw "Microsoft installer signature validation failed: $($signature.Status)"
    }
    $log = Join-Path $destination 'setup.log'
    $trustedHosts = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
    Push-Location (Split-Path $installer)
    try {
        & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File $installer -SkipSettingTrustedHost *> $log
        if ($LASTEXITCODE -ne 0 -or !(Select-String -Path $log -SimpleMatch 'Installation completed successfully.' -Quiet)) {
            throw "Microsoft setup failed (exit $LASTEXITCODE). Inspect $log."
        }
        Write-Output "Microsoft setup completed. Review warnings in $log."
    } finally {
        Pop-Location
        # Some packages set a wildcard even with -SkipSettingTrustedHost.
        if ((Get-Item WSMan:\localhost\Client\TrustedHosts).Value -eq '*' -and $trustedHosts -ne '*') {
            Set-Item WSMan:\localhost\Client\TrustedHosts -Value ([string]$trustedHosts) -Force
        }
    }
}
if ((Get-Content $config -Raw | ConvertFrom-Json).CacheDirectory -ne 'F:\') { throw 'Unexpected cache path.' }
if ((Get-Service W3SVC).Status -ne 'Running') { throw 'IIS is not running.' }
Get-NetTCPConnection -LocalPort 44368 -State Listen | Select-Object LocalAddress,LocalPort
Write-Output 'Configuration Manager listener ready. Azure registration must be verified separately.'
