#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight','Media','Guests','Domain','Wsus','Sync','Scan','Baseline','Agent','Pilot','Gpo','Verify','Negative','Private','PrivateFailure','Exclude','Wave','DisableGpo','Install','Edition','Activate','Stage','Report','WsusConsole','Console','ChangePassword')]
    [string]$Step,
    [ValidateSet('LAB-DC01','LAB-WSUS01','LAB-W16-01','LAB-W16-02','LAB-W16-03')][string]$GuestName,
    [switch]$IncludeWave,
    [switch]$ExcludedOnly,
    [switch]$PilotOnly,
    [ValidatePattern('^KB[0-9]{6,8}$')][string]$ApprovedKB,
    [guid]$ClientId,
    [Security.SecureString]$OnboardingSecret
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module "$PSScriptRoot\ArcLab.psm1" -Force
Add-Type -AssemblyName System.Security
$config = Import-PowerShellDataFile "$PSScriptRoot\ArcLab.psd1"
$root = $config.Root
$evidence = "$root\evidence"
$dc = 'LAB-DC01'
$wsus = 'LAB-WSUS01'
$pilot = 'LAB-W16-01'
$wave = 'LAB-W16-03'
if ($ExcludedOnly -and ($IncludeWave -or $Step -notin 'Preflight','Guests','Domain','Baseline','Scan')) {
    throw 'Use -ExcludedOnly without -IncludeWave for Preflight, Guests, Domain, Baseline or Scan only.'
}
$interactive = $Step -in 'Console','ChangePassword','WsusConsole','Activate'
if ($Step -eq 'WsusConsole') { $GuestName = $wsus }
$targeted = $interactive -or $Step -eq 'Edition'
if ($targeted -ne [bool]$GuestName) { throw 'Use -GuestName with Console, ChangePassword, Edition or Activate only.' }
if ($Step -in 'Edition','Activate' -and $GuestName -notin $pilot,$wave) { throw "$Step is limited to LAB-W16-01 and LAB-W16-03." }
if ($interactive -and ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or -not [Environment]::UserInteractive)) {
    throw "$Step requires an interactive administrator on m2."
}
if ($GuestName -eq $wave) { $IncludeWave = $true }
if (($Step -eq 'Install') -ne [bool]$ApprovedKB) { throw 'Specify one -ApprovedKB KBnnnnnnn only with Install.' }
if ($PilotOnly -and ($Step -ne 'Verify' -or $IncludeWave)) { throw 'Use -PilotOnly with Verify without -IncludeWave.' }
if ($Step -in 'Wave','Exclude' -and -not $IncludeWave) { throw 'Add -IncludeWave for LAB-W16-03.' }
if ($Step -eq 'Gpo' -and (-not $ClientId -or -not $OnboardingSecret -or -not $OnboardingSecret.Length)) {
    throw 'Gpo requires -ClientId and -OnboardingSecret (SecureString) on m2.'
}
if ($config.PrivateLinkScope -and $config.PrivateLinkScope -notmatch "^/subscriptions/$($config.Subscription)/resourceGroups/[^/]+/providers/Microsoft.HybridCompute/privateLinkScopes/[^/]+$") {
    throw 'Expected an Arc private link scope resource ID in the lab subscription.'
}
$imds = Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 -Headers @{Metadata='true'} -Uri 'http://169.254.169.254/metadata/instance/compute?api-version=2023-07-01'
if ($imds.name -ne $config.HostName -or $env:COMPUTERNAME -ne $config.HostName -or
    $imds.subscriptionId -ne $config.Subscription -or $imds.resourceGroupName -ne $config.ResourceGroup -or $imds.location -ne $config.Region) {
    throw 'Azure IMDS identity does not match the configured m2 host.'
}
if ($imds.securityProfile.securityType -and $imds.securityProfile.securityType -ne 'Standard' -or
    $imds.securityProfile.secureBootEnabled -eq 'true' -or $imds.securityProfile.virtualTpmEnabled -eq 'true') {
    throw 'Standard host security required. Do not change the existing VM security settings.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ([int]$os.BuildNumber -lt 17763 -or -not (Get-WindowsFeature Hyper-V).Installed -or (Get-Service vmms).Status -ne 'Running') {
    throw 'm2 requires a working Server 2019+ Hyper-V installation. No automatic host upgrade or reboot.'
}
if ([int]$os.BuildNumber -ne 20348) { Write-Warning "Reusing $($os.Caption), not the proposed Server 2022 host." }
$disk = Get-Partition -DriveLetter D | Get-Disk
if ($disk.IsBoot -or -not @($imds.storageProfile.dataDisks | Where-Object {
    $_.managedDisk.id -and [math]::Abs([double]$_.diskSizeGB - $disk.Size/1GB) -lt 2
}).Count) { throw 'D: must be a persistent managed data disk, not Azure temporary storage.' }
$plan = Get-ArcLabPlan $config @(Get-NetNat) -IncludeWave:$IncludeWave -ExcludedOnly:$ExcludedOnly
$switchName = $plan.Switch
$switch = Get-VMSwitch | Where-Object Name -eq $switchName
$gateway = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq $plan.Gateway)
if ($switch -and $switch.SwitchType -ne 'Internal') { throw "$switchName must be internal." }
if (-not $plan.CreateNat -and (-not $switch -or $gateway.Count -ne 1 -or $gateway[0].PrefixLength -ne 24 -or
    $gateway[0].InterfaceAlias -ne "vEthernet ($switchName)")) { throw "Invalid NAT gateway for $switchName." }
if ($plan.CreateNat -and ($switch -or $gateway.Count -or (Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq $plan.Prefix))) {
    throw 'Existing switch, address or route conflicts with the new NAT. Inspect m2 before continuing.'
}
$all = @(Get-VM)
if ($ExcludedOnly) {
    if (-not (Test-Path -LiteralPath "$root\forest-created" -PathType Leaf)) { throw 'An existing lab forest is required.' }
    foreach ($server in $dc,$wsus) {
        $dependency = $all | Where-Object Name -eq $server
        if ($dependency.State -ne 'Running') { throw "$server must already be running." }
        $ip = if ($server -eq $dc) { $plan.DNS } else { $plan.WsusIP }
        Assert-ArcLabVM $dependency @{ Name = $server; IP = $ip } $plan
    }
}
$scopes = @()
if ($Step -in 'Preflight','Guests' -and (Get-WindowsFeature DHCP).Installed) {
    $scopes = @(Get-DhcpServerv4Scope | Where-Object State -eq Active)
}
$ram = 0
$new = 0
foreach ($guest in $plan.Guests) {
    if ($targeted -and $guest.Name -ne $GuestName) { continue }
    $vm = $all | Where-Object Name -eq $guest.Name
    if ($vm) { Assert-ArcLabVM $vm $guest $plan }
    elseif ($Step -notin 'Preflight','Media','Guests') { throw "Missing guest $($guest.Name); run Guests first." }
    else { $new++ }
    if ($vm.State -ne 'Running') { $ram += $guest.MemoryGB }
    if ($Step -notin 'Preflight','Media','Guests' -and $vm.State -ne 'Running') { throw "$($guest.Name) not running. Run Guests." }
    foreach ($scope in $scopes) {
        $address = [version]$guest.IP
        if ($address -ge [version]$scope.StartRange.ToString() -and $address -le [version]$scope.EndRange.ToString()) {
            throw "$address is inside the existing DHCP range. Choose an unused static address."
        }
    }
    if ($Step -in 'Preflight','Guests' -and $vm.NetworkAdapters.IPAddresses -notcontains $guest.IP -and -not $plan.CreateNat) {
        $ip = $guest.IP
        $conflict = $all | Where-Object { $_.Name -ne $guest.Name -and ($_.NetworkAdapters.IPAddresses -contains $ip -or $_.Notes -match "\b$([regex]::Escape($ip))\b") }
        if ($conflict -or (Test-Connection -ComputerName $ip -Count 1 -Quiet) -or
            (Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $ip -and $_.State -in 'Reachable','Stale','Permanent','Delay','Probe' })) {
            throw "Address $ip is already in use; choose a free lab address in ArcLab.psd1."
        }
    }
}
$free = [math]::Floor((Get-Volume -DriveLetter D).SizeRemaining/1GB)
$freeRAM = [math]::Floor($os.FreePhysicalMemory/1MB)
if ($Step -in 'Preflight','Media','Guests') {
    $info = @{ OS = $os.Caption; RAMFreeGB = $freeRAM; DiskFreeGB = $free; Switch = $switchName; Prefix = $plan.Prefix
        Gateway = $plan.Gateway; Guests = $plan.Guests; ExistingVMs = $all.Name }
    $info | ConvertTo-Json -Depth 4
    if ($freeRAM -lt ($ram+8) -or $free -lt (40*$new+60)) { throw 'Insufficient host headroom for startup, dynamic disks, media and WSUS.' }
    if ($Step -eq 'Preflight') { return }
}

function Initialize-ArcFolder {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($Path,$acl)
    }
    $item = Get-Item -LiteralPath $Path
    $acl = Get-Acl -LiteralPath $Path
    $unexpected = $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544'
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not $acl.AreAccessRulesProtected -or $unexpected) { throw "Unsafe lab folder ACL or path: $Path" }
}

function Get-GuestCredential {
    param([string]$Name, [switch]$Domain, [switch]$Create)
    $user = "$Name\Administrator"
    if ($Domain) { $Name = $dc; $user = "$($config.NetBIOS)\Administrator" }
    $file = "$root\secrets\$Name.bin"
    if (-not (Test-Path -LiteralPath $file)) {
        if (-not $Create) { throw "Missing protected credential for $Name." }
        $bytes = New-Object byte[] 30
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $data = [Text.Encoding]::UTF8.GetBytes(('La!9' + [Convert]::ToBase64String($bytes)))
        [IO.File]::WriteAllBytes($file,[Security.Cryptography.ProtectedData]::Protect($data,$null,'LocalMachine'))
    }
    $data = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file),$null,'LocalMachine')
    [pscredential]::new($user,(ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString($data)) -AsPlainText -Force))
}

function Invoke-Guest {
    param([string]$Name, [scriptblock]$Action, [object[]]$Arguments = @(), [switch]$LocalDC)
    $credential = Get-GuestCredential $Name -Domain:($Name -eq $dc -and -not $LocalDC)
    Invoke-Command -VMName $Name -Credential $credential -ScriptBlock $Action -ArgumentList $Arguments -ErrorAction Stop
}

function Wait-Guest {
    param([string]$Name, [switch]$LocalDC, [datetime]$After = [datetime]::MinValue)
    $until = [datetime]::UtcNow.AddMinutes(25)
    do {
        try {
            $boot = Invoke-Guest $Name {
                $s = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
                if (-not $s.SystemSetupInProgress -and -not $s.OOBEInProgress) {
                    (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
                }
            } -LocalDC:$LocalDC
            if ($boot -and $boot -gt $After) { return }
            $reason = 'waiting for Windows setup or restart'
        }
        catch [Management.Automation.Remoting.PSRemotingTransportException] { $reason = $_.Exception.Message }
        catch {
            # Server 2016 can drop a newly opened PowerShell Direct session during first domain boot.
            if ($_.Exception.Message -notmatch 'A remote session might have ended') { throw }
            $reason = $_.Exception.Message
        }
        Start-Sleep -Seconds 15
    } until ([datetime]::UtcNow -gt $until)
    throw "$Name PowerShell Direct timed out: $reason"
}

function Get-GuestArcStatus {
    param([string]$Name)
    $agent = Invoke-Guest $Name {
        param($region,$private)
        $ErrorActionPreference = 'Stop'
        $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
        $options = @('check','--location',$region)
        if ($private) { $options += '--enable-pls-check' }
        $check = & $exe @options
        if ($LASTEXITCODE) { throw "Arc network check failed: $check" }
        $raw = & $exe show --json
        if ($LASTEXITCODE) { throw 'azcmagent show failed.' }
        $state = ($raw -join "`n") | ConvertFrom-Json
        $version = & $exe version
        if ($LASTEXITCODE -or "$version" -notmatch '\d+\.\d+(\.\d+){0,2}') { throw "Unknown agent version: $version" }
        $id = $state.resourceId
        if (-not $id -and $state.subscriptionId -and $state.resourceGroup -and $state.resourceName) {
            $id = "/subscriptions/$($state.subscriptionId)/resourceGroups/$($state.resourceGroup)/providers/Microsoft.HybridCompute/machines/$($state.resourceName)"
        }
        @{ status = $state.status; resourceId = $id; version = $Matches[0]; location = $state.location
            tenantId = $state.tenantId; lastHeartbeat = $state.lastHeartbeat; network = $check }
    } -Arguments @($config.Region,[bool]$config.PrivateLinkScope)
    Assert-ArcAgent $agent $config $Name
    if ($agent.tenantId -ne $config.TenantId) { throw "Wrong Arc tenant for $Name." }
    $agent
}

Initialize-ArcFolder $root
if ($Step -in 'Console','WsusConsole') {
    Enter-PSSession -VMName $GuestName -Credential (Get-GuestCredential $GuestName -Domain:($GuestName -eq $dc))
    return
}
$lock = [IO.File]::Open("$root\operation.lock",'OpenOrCreate','ReadWrite','None')
try {
    Initialize-ArcFolder "$root\secrets"
    New-Item -Path $evidence -ItemType Directory -Force | Out-Null
    if ($ExcludedOnly -and $Step -in 'Domain','Baseline','Scan') {
        $joined = Invoke-Guest $wave { (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
        if (-not $joined -and $Step -ne 'Domain') { throw "Join $wave to Arc-Excluded first." }
        Invoke-Guest $dc {
            param($domain,$name,$joined)
            $ErrorActionPreference = 'Stop'
            $ad = Get-ADDomain
            if ($ad.DNSRoot -ne $domain) { throw "Unexpected forest: $($ad.DNSRoot)" }
            $ou = "OU=Arc-Excluded,OU=CSC-LAB,$($ad.DistinguishedName)"
            $computer = Get-ADComputer -Filter "Name -eq '$name'"
            if (($joined -and $computer.DistinguishedName -ne "CN=$name,$ou") -or (-not $joined -and $computer)) {
                throw "Unexpected AD account or OU for $name. Inspect before continuing."
            }
            $links = (Get-GPInheritance -Target $ou).InheritedGpoLinks
            if ($links.DisplayName -notcontains 'CSC-ArcLab WSUS clients') { throw 'Missing WSUS policy in Arc-Excluded.' }
            foreach ($link in $links) {
                if ($link.DisplayName -notin 'Default Domain Policy','CSC-ArcLab WSUS clients' -or
                    (Get-GPOReport -Guid $link.GpoId -ReportType Xml) -match 'AzureConnectedMachineAgent|azcmagent|Arc Agent Installation|EnableAzureArc|ArcOnboarding|Azure Arc Servers Onboarding') {
                    throw "Review unexpected policy in Arc-Excluded before proceeding: $($link.DisplayName)"
                }
            }
        } -Arguments @($config.Domain,$wave,$joined)
    }
    switch ($Step) {
        'Activate' {
            $activation = ${function:Invoke-ArcWindowsActivation}
            $before = Invoke-Guest $GuestName $activation -Arguments @($GuestName)
            if ($before.LicenseStatus -eq 1) {
                Write-Host "$GuestName Windows is already activated ($($before.Channel)). No change."
                return
            }
            $key = Read-Host "Assigned Windows Server 2016 Datacenter retail key for $GuestName (blank cancels)" -AsSecureString
            try {
                if (-not $key.Length) { throw 'Activation cancelled. No key installed.' }
                $after = Invoke-Guest $GuestName $activation -Arguments @($GuestName,$key)
            }
            finally { $key.Dispose() }
            if ($after.LicenseStatus -ne 1) { throw "Windows activation not confirmed on $GuestName." }
            Write-Host "$GuestName Windows activation verified: $($after.Channel), LicenseStatus=1 (Licensed)."
        }
        'ChangePassword' {
            $isDC = $GuestName -eq $dc
            $account = Get-GuestCredential $GuestName -Domain:$isDC
            $file = "$root\secrets\$GuestName.bin"
            $new = Read-Host "New unique password for $($account.UserName) on $GuestName" -AsSecureString
            $repeat = Read-Host 'Confirm password' -AsSecureString
            $password = [pscredential]::new('new',$new).GetNetworkCredential().Password
            if ($new.Length -lt 14 -or $password -cne [pscredential]::new('repeat',$repeat).GetNetworkCredential().Password) {
                throw 'Passwords must match and contain at least 14 characters. No change made.'
            }
            if ($password -ceq $account.GetNetworkCredential().Password) { throw 'Choose a different password.' }
            $pending = "$file.$([guid]::NewGuid()).pending"
            $protected = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($password),$null,'LocalMachine')
            $password = $null
            [IO.File]::WriteAllBytes($pending,$protected)
            # Keep a protected recovery copy if the session drops between the guest change and local replacement.
            try {
                $changed = Invoke-Guest $GuestName {
                    param($expected,$domainController,$old,$new)
                    $ErrorActionPreference = 'Stop'
                    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                    if ($env:COMPUTERNAME -ne $expected -or $identity.User.Value -notmatch '-500$') { throw 'Unexpected guest or administrator identity.' }
                    if ($domainController) {
                        Set-ADAccountPassword -Identity $identity.User.Value -OldPassword $old -NewPassword $new
                    }
                    else { Set-LocalUser -SID $identity.User -Password $new }
                    $env:COMPUTERNAME
                } -Arguments @($GuestName,$isDC,$account.Password,$new)
                if ($changed -ne $GuestName) { throw 'Missing guest password change confirmation.' }
                [IO.File]::Replace($pending,$file,"$pending.previous")
            }
            catch {
                Write-Warning "Password change not confirmed. Check the guest and protected pending file $pending before retrying."
                throw
            }
            $verified = Invoke-Guest $GuestName { $env:COMPUTERNAME }
            if ($verified -ne $GuestName) { throw 'Could not verify the updated login.' }
            Remove-Item -LiteralPath "$pending.previous"
            Write-Host "Verified new login: $($account.UserName) on $GuestName."
        }
        'Stage' {
            $dest = "$root\ex2-arc"
            if ($dest -eq $PSScriptRoot) { throw 'Stage is for use from the workstation.' }
            New-Item -Path $dest -ItemType Directory -Force | Out-Null
            Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object Extension -in '.ps1','.psm1','.psd1','.xml' |
                Copy-Item -Destination $dest -Force
            Write-Host "Staged interactive steps in $dest"
        }
        'Report' {
            foreach ($guest in $plan.Guests) {
                $name = $guest.Name
                $vm = Get-VM -Name $name
                "$name $($vm.State) $($vm.Status) $($vm.NetworkAdapters.IPAddresses -join ',')"
                $local = $name -eq $dc -and -not (Test-Path -LiteralPath "$root\forest-created")
                Invoke-Guest $name {
                    $ErrorActionPreference = 'Stop'
                    $net = Get-NetIPAddress -AddressFamily IPv4 | Where-Object InterfaceAlias -notlike 'Loopback*'
                    foreach ($ip in $net) {
                        "$($ip.InterfaceAlias) $($ip.IPAddress)/$($ip.PrefixLength) $($ip.PrefixOrigin) $($ip.AddressState)"
                    }
                } -LocalDC:$local
            }
            $groups = Get-ChildItem -LiteralPath $evidence -Filter '*.json' | Sort-Object Name |
                Group-Object { $_.Name -replace '^\d{8}T\d+Z-','' }
            foreach ($group in $groups) {
                $item = Get-Content -LiteralPath $group.Group[-1].FullName -Raw | ConvertFrom-Json
                "$($item.Timestamp) $($item.Server) $($item.Check) $($item.Result)"
                if ($item.Result -eq 'FAIL') { ($item.Detail -split "`n")[0] }
                elseif ($item.Check -in 'N01','N02','N03','ManagedUpdate') { $item.Detail | ConvertTo-Json -Compress }
                elseif ($item.Check -eq 'Sync') { $item.Detail.Clients | ConvertTo-Json -Compress }
            }
        }
        { $_ -in 'Media','Guests' } { . "$PSScriptRoot\New-ArcGuests.ps1" }
        'Domain' { . "$PSScriptRoot\Set-ArcDomain.ps1" }
        { $_ -in 'Wsus','Sync','Scan','Install' } { . "$PSScriptRoot\Set-ArcWsus.ps1" }
        { $_ -in 'Agent','Pilot','Gpo','Exclude','Wave','DisableGpo' } { . "$PSScriptRoot\Connect-ArcPilot.ps1" }
        'Edition' { . "$PSScriptRoot\Set-ArcEdition.ps1" }
        default { . "$PSScriptRoot\Test-ArcLab.ps1" }
    }
}
finally { $lock.Dispose() }
