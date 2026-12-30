#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight','Edition','Agent','Connect','Verify','Scan','Stage','Report','Console','Activate')]
    [string]$Step,
    [string]$AccessToken,
    [guid]$ServicePrincipalId,
    [Security.SecureString]$ServicePrincipalSecret,
    [switch]$UseDeviceCode
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module "$PSScriptRoot\Ex3Arc.psm1" -Force
Add-Type -AssemblyName System.Security

$config = Import-PowerShellDataFile "$PSScriptRoot\Ex3Arc.psd1"
$labRoot = $config.LabRoot
$stageRoot = $config.StageRoot
$evidence = "$stageRoot\evidence"
$guestName = $config.Guest.Name

$interactive = $Step -in 'Console','Activate'
if ($interactive -and ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or -not [Environment]::UserInteractive)) {
    throw "$Step requires an interactive administrator session on $($config.HostName)."
}
if ($UseDeviceCode -and ($Step -ne 'Connect' -or [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or -not [Environment]::UserInteractive)) {
    throw '-UseDeviceCode requires -Step Connect in an interactive session on m2.'
}
if ($Step -eq 'Connect') {
    $authModes = @([bool]$AccessToken, [bool]$ServicePrincipalId, [bool]$UseDeviceCode) | Where-Object { $_ }
    if ($authModes.Count -gt 1) {
        throw 'Specify only one authentication mode for Connect (-AccessToken, -ServicePrincipalId/-ServicePrincipalSecret, or -UseDeviceCode).'
    }
    if ($ServicePrincipalId -and (-not $ServicePrincipalSecret -or -not $ServicePrincipalSecret.Length)) {
        throw '-ServicePrincipalId requires -ServicePrincipalSecret.'
    }
}

$imds = Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/instance/compute?api-version=2023-07-01'
if ($imds.name -ne $config.HostName -or $env:COMPUTERNAME -ne $config.HostName -or
    $imds.subscriptionId -ne $config.Subscription -or $imds.resourceGroupName -ne $config.ResourceGroup -or $imds.location -ne $config.Region) {
    throw "Azure IMDS host identity does not match expected $($config.HostName) in $($config.ResourceGroup)."
}
$hostOs = Get-CimInstance Win32_OperatingSystem
if ([int]$hostOs.BuildNumber -lt 17763 -or -not (Get-WindowsFeature Hyper-V).Installed -or (Get-Service vmms).Status -ne 'Running') {
    throw "$($config.HostName) requires Windows Server 2019+ with Hyper-V running."
}
$dataDisk = Get-Partition -DriveLetter D | Get-Disk
if ($dataDisk.IsBoot -or -not @($imds.storageProfile.dataDisks | Where-Object {
    $_.managedDisk.id -and [math]::Abs([double]$_.diskSizeGB - $dataDisk.Size / 1GB) -lt 2
}).Count) {
    throw 'Drive D: must be a persistent Azure managed data disk.'
}
$freeDiskGB = [math]::Floor((Get-Volume -DriveLetter D).SizeRemaining / 1GB)

$plan = Get-Ex3NetworkPlan $config @(Get-NetNat)
$switch = Get-VMSwitch | Where-Object Name -eq $plan.Switch
$gw = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq $plan.Gateway)
if (-not $switch -or $switch.SwitchType -ne 'Internal' -or $gw.Count -ne 1 -or $gw[0].PrefixLength -ne 24) {
    throw "Invalid Hyper-V internal switch or NAT gateway for $($plan.Switch)."
}

$allVms = @(Get-VM)
Assert-Ex3GuestVM ($allVms | Where-Object Name -eq $guestName) $plan $guestName $plan.GuestIP
if ($Step -notin 'Stage','Console','Activate') {
    Assert-Ex3GuestVM ($allVms | Where-Object Name -eq $config.DcName) $plan $config.DcName $plan.DcIP
    Assert-Ex3GuestVM ($allVms | Where-Object Name -eq $config.WsusName) $plan $config.WsusName $plan.WsusIP
}

function Initialize-Ex3RestrictedFolder {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($Path, $acl)
    }
    $item = Get-Item -LiteralPath $Path
    $acl = Get-Acl -LiteralPath $Path
    $unexpected = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544'
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not $acl.AreAccessRulesProtected -or $unexpected) {
        throw "Unsafe folder ACL or reparse point: $Path"
    }
}

function Get-Ex3GuestCredential {
    param([string]$Name, [switch]$DomainDC)
    $secretName = if ($DomainDC) { $config.DcName } else { $Name }
    $user = if ($DomainDC) { "$($config.NetBIOS)\Administrator" } else { "$Name\Administrator" }
    $file = "$labRoot\secrets\$secretName.bin"
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing DPAPI credential file for $secretName at $file." }
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file), $null, 'LocalMachine')
    [pscredential]::new($user, (ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString($bytes)) -AsPlainText -Force))
}

function Invoke-Ex3Guest {
    param([string]$Name, [scriptblock]$Action, [object[]]$Arguments = @(), [switch]$DomainDC)
    $cred = Get-Ex3GuestCredential $Name -DomainDC:$DomainDC
    Invoke-Command -VMName $Name -Credential $cred -ScriptBlock $Action -ArgumentList $Arguments -ErrorAction Stop
}

function Wait-Ex3Guest {
    param([string]$Name, [datetime]$After = [datetime]::MinValue)
    $until = [datetime]::UtcNow.AddMinutes(25)
    do {
        try {
            $boot = Invoke-Ex3Guest $Name {
                $s = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
                if (-not $s.SystemSetupInProgress -and -not $s.OOBEInProgress) {
                    (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
                }
            }
            if ($boot -and $boot -gt $After) { return }
            $reason = 'waiting for Windows setup/servicing restart'
        }
        catch [Management.Automation.Remoting.PSRemotingTransportException] { $reason = $_.Exception.Message }
        catch {
            if ($_.Exception.Message -notmatch 'A remote session might have ended') { throw }
            $reason = $_.Exception.Message
        }
        Start-Sleep -Seconds 15
    } until ([datetime]::UtcNow -gt $until)
    throw "$Name PowerShell Direct timed out: $reason"
}

function Get-Ex3GuestArcStatus {
    param([string]$Name = $guestName)
    $agent = Invoke-Ex3Guest $Name {
        param($region, $hasPls)
        $ErrorActionPreference = 'Stop'
        $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
        if (-not (Test-Path -LiteralPath $exe)) { throw 'azcmagent.exe is not installed.' }
        $opts = @('check', '--location', $region)
        if ($hasPls) { $opts += '--enable-pls-check' }
        $check = & $exe @opts
        if ($LASTEXITCODE -ne 0) { throw "azcmagent check failed: $($check -join "`n")" }
        $raw = & $exe show --json
        if ($LASTEXITCODE -ne 0) { throw 'azcmagent show --json failed.' }
        $state = ($raw -join "`n") | ConvertFrom-Json
        $ver = & $exe version
        if ($LASTEXITCODE -ne 0 -or "$ver" -notmatch '\d+\.\d+(\.\d+){0,2}') { throw "Invalid azcmagent version: $ver" }
        $id = $state.resourceId
        if (-not $id -and $state.subscriptionId -and $state.resourceGroup -and $state.resourceName) {
            $id = "/subscriptions/$($state.subscriptionId)/resourceGroups/$($state.resourceGroup)/providers/Microsoft.HybridCompute/machines/$($state.resourceName)"
        }
        @{
            status = $state.status
            resourceId = $id
            version = $Matches[0]
            location = $state.location
            tenantId = $state.tenantId
            lastHeartbeat = $state.lastHeartbeat
            network = $check
        }
    } -Arguments @($config.Region, [bool]$config.PrivateLinkScope)
    Assert-Ex3ArcAgent $agent $config $Name
    $agent
}

Initialize-Ex3RestrictedFolder $labRoot
Initialize-Ex3RestrictedFolder "$labRoot\secrets"
if ($Step -eq 'Console') {
    Enter-PSSession -VMName $guestName -Credential (Get-Ex3GuestCredential $guestName)
    return
}

$lock = [IO.File]::Open("$labRoot\operation.lock", 'OpenOrCreate', 'ReadWrite', 'None')
try {
    Initialize-Ex3RestrictedFolder $stageRoot
    New-Item -Path $evidence -ItemType Directory -Force | Out-Null

    switch ($Step) {
        'Activate' {
            $fn = ${function:Invoke-Ex3WindowsActivation}
            $before = Invoke-Ex3Guest $guestName $fn -Arguments @($guestName)
            if ($before.LicenseStatus -eq 1) {
                Write-Host "$guestName Windows is already activated ($($before.Channel)). No change."
                return
            }
            $key = Read-Host "Assigned Windows Server 2016 Datacenter retail key for $guestName (blank cancels)" -AsSecureString
            try {
                if (-not $key.Length) { throw 'Activation cancelled. No key installed.' }
                $after = Invoke-Ex3Guest $guestName $fn -Arguments @($guestName, $key)
            }
            finally { $key.Dispose() }
            if ($after.LicenseStatus -ne 1) { throw "Windows activation not confirmed on $guestName." }
            Write-Host "$guestName Windows activation verified: $($after.Channel), LicenseStatus=1 (Licensed)."
        }
        'Stage' {
            if ($stageRoot -eq $PSScriptRoot) { throw 'Run Stage from the workstation via Invoke-Ex3ArcRemote.ps1.' }
            Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object Extension -in '.ps1','.psm1','.psd1' |
                Copy-Item -Destination $stageRoot -Force
            Write-Host "Staged ex3-arc toolkit in $stageRoot"
        }
        'Report' {
            $vm = Get-VM -Name $guestName
            "$guestName $($vm.State) Heartbeat=$($vm.Heartbeat) Uptime=$($vm.Uptime) IP=$($plan.GuestIP)"
            $snaps = @(Get-VMSnapshot -VMName $guestName)
            "Snapshots=$(if ($snaps.Count) { ($snaps | ForEach-Object Name) -join '; ' } else { 'none' })"
            $groups = Get-ChildItem -LiteralPath $evidence -Filter '*.json' -ErrorAction SilentlyContinue |
                Sort-Object Name | Group-Object { $_.Name -replace '^\d{8}T\d+Z-','' }
            foreach ($g in $groups) {
                $item = Get-Content -LiteralPath $g.Group[-1].FullName -Raw | ConvertFrom-Json
                "$($item.Timestamp) $($item.Server) $($item.Check) $($item.Result)"
                if ($item.Result -eq 'FAIL') { ($item.Detail -split "`n")[0] }
            }
        }
        'Edition' { . "$PSScriptRoot\Set-Ex3Edition.ps1" }
        { $_ -in 'Agent','Connect' } {
            if ($Step -eq 'Connect' -and -not ($AccessToken -or $ServicePrincipalId -or $UseDeviceCode)) {
                $existing = Invoke-Ex3Guest $guestName {
                    $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
                    if (-not (Test-Path -LiteralPath $exe)) { return $null }
                    $raw = & $exe show --json
                    if ($LASTEXITCODE -ne 0) { return $null }
                    ($raw -join "`n") | ConvertFrom-Json
                }
                if (-not $existing -or $existing.status -ne 'Connected') {
                    throw 'Connect requires authentication (-AccessToken via Invoke-Ex3ArcRemote.ps1, -ServicePrincipalId/-ServicePrincipalSecret, or -UseDeviceCode on m2).'
                }
            }
            . "$PSScriptRoot\Connect-Ex3Arc.ps1"
        }
        default { . "$PSScriptRoot\Test-Ex3Arc.ps1" }
    }
}
finally {
    $AccessToken = $null
    $lock.Dispose()
}
