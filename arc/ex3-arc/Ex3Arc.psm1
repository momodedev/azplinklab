#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

function Get-Ex3NetworkPlan {
    param([hashtable]$Config, [object[]]$Nats)
    if (-not $Nats -or $Nats.Count -eq 0) { throw 'Expected an active lab WinNAT on m2; none found.' }
    if ($Nats.Count -gt 1) { throw 'Multiple WinNAT prefixes found on m2; inspect host networking before continuing.' }
    $nat = $Nats[0]
    if (-not $nat.Active) { throw "Inactive WinNAT: $($nat.Name)" }
    $shared = switch ($nat.InternalIPInterfaceAddressPrefix) {
        '192.168.0.0/24' { $true }
        '10.77.0.0/24' {
            if ($nat.Name -ne 'CSC-LAB-NAT') { throw 'The 10.77.0.0/24 prefix belongs to an unexpected NAT.' }
            $false
        }
        default { throw "Unexpected WinNAT prefix $($nat.InternalIPInterfaceAddressPrefix); refusing to proceed." }
    }
    $prefix = if ($shared) { '192.168.0' } else { '10.77.0' }
    $switchName = if ($shared) { 'InternalNAT' } else { 'LAB-NAT' }
    $g = $Config.Guest
    $guestIp = "$prefix.$(if ($shared) { $g.SharedOctet } else { $g.Octet })"
    $dcIp = "$prefix.$(if ($shared) { $g.DcSharedOctet } else { $g.DcOctet })"
    $wsusIp = "$prefix.$(if ($shared) { $g.WsusSharedOctet } else { $g.WsusOctet })"
    @{
        Switch = $switchName
        Prefix = "$prefix.0/24"
        Gateway = "$prefix.1"
        GuestName = $g.Name
        GuestIP = $guestIp
        DcIP = $dcIp
        WsusIP = $wsusIp
    }
}

function Assert-Ex3GuestVM {
    param($VM, [hashtable]$Plan, [string]$ExpectedName = $Plan.GuestName, [string]$ExpectedIP = $Plan.GuestIP)
    if (-not $VM) { throw "Missing Hyper-V guest $ExpectedName on m2." }
    if ($VM.Name -ne $ExpectedName -or $VM.Notes -ne "CSC-ArcLab/ex2 $ExpectedIP" -or $VM.Generation -ne 2) {
        throw "Foreign VM or unexpected metadata on $ExpectedName (Notes='$($VM.Notes)', Gen=$($VM.Generation))."
    }
    if (@($VM.NetworkAdapters).Count -ne 1 -or $VM.NetworkAdapters[0].SwitchName -ne $Plan.Switch) {
        throw "$ExpectedName is not attached exclusively to $($Plan.Switch)."
    }
    if ($VM.State -ne 'Running') { throw "$ExpectedName is $($VM.State); start it before running ex3-arc." }
}

function Assert-Ex3WsusPolicy {
    param($Policy, [string]$Url, $Before)
    $expected = @{
        WUServer = $Url
        WUStatusServer = $Url
        UseWUServer = 1
        AUOptions = 2
        NoAutoUpdate = 0
        NoAutoRebootWithLoggedOnUsers = 1
    }
    foreach ($key in $expected.Keys) {
        if ($null -eq $Policy -or $null -eq $Policy.$key -or $Policy.$key -ne $expected[$key]) {
            throw "Invalid WSUS policy $key='$($Policy.$key)' (expected '$($expected[$key])')."
        }
        if ($Before -and $Before.$key -ne $Policy.$key) {
            throw "WSUS policy drift detected on $key ('$($Before.$key)' -> '$($Policy.$key)')."
        }
    }
}

function Get-Ex3EditionAction {
    param($State)
    if ($State.DomainRole -ge 4) { throw 'Evaluation conversion is not supported on a domain controller.' }
    if ($State.DomainRole -ne 3) { throw "Expected a domain member server (DomainRole=3); found '$($State.DomainRole)'." }
    if ("$($State.Build)" -ne '14393') { throw "Expected Windows Server 2016 build 14393; found '$($State.Build)'." }
    if ($State.RebootPending) { throw 'Component Based Servicing restart is pending; inspect or complete reboot before edition operations.' }
    switch ($State.Edition) {
        'ServerDatacenter' {
            if ($State.SKU -ne 8) { throw "EditionID is ServerDatacenter, but OperatingSystemSKU is '$($State.SKU)' instead of 8." }
            'None'
        }
        'ServerDatacenterEval' {
            if (@($State.Targets) -notcontains 'ServerDatacenter') {
                throw 'DISM does not offer ServerDatacenter as a valid target edition.'
            }
            if (-not $State.EditionLicensePresent -and -not ($State.UBR -eq 693 -and $State.VolumeLicenseStaged)) {
                throw 'Missing Datacenter license payload in WinSxS and no staged volume license text available for 14393.693.'
            }
            'Convert'
        }
        default { throw "Unsupported edition '$($State.Edition)'; expected ServerDatacenterEval or ServerDatacenter." }
    }
}

function Get-Ex3OnboardingAction {
    param($AgentState, [hashtable]$Config, [string]$Name = $Config.Guest.Name)
    if (-not $AgentState) { return 'Connect' }
    $expectedId = "/subscriptions/$($Config.Subscription)/resourceGroups/$($Config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/$Name"
    if ($AgentState.status -eq 'Connected') {
        Assert-Ex3ArcAgent $AgentState $Config $Name
        return 'None'
    }
    if ($AgentState.resourceId -or $AgentState.subscriptionId) {
        if ($AgentState.resourceId -and $AgentState.resourceId -ne $expectedId) {
            throw "Existing Arc identity points to '$($AgentState.resourceId)', expected '$expectedId'."
        }
        throw "Existing Arc registration on $Name is '$($AgentState.status)'; inspect agent health rather than overwriting registration."
    }
    'Connect'
}

function Assert-Ex3ArcAgent {
    param($Agent, [hashtable]$Config, [string]$Name = $Config.Guest.Name)
    $expectedId = "/subscriptions/$($Config.Subscription)/resourceGroups/$($Config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/$Name"
    if ($Agent.status -ne 'Connected' -or $Agent.resourceId -ne $expectedId -or $Agent.location -ne $Config.Region) {
        throw "Unexpected Arc registration: status='$($Agent.status)' id='$($Agent.resourceId)' location='$($Agent.location)'"
    }
    if ($Agent.tenantId -and $Agent.tenantId -ne $Config.TenantId) {
        throw "Unexpected Arc tenant '$($Agent.tenantId)' (expected '$($Config.TenantId)')."
    }
    if (-not $Agent.version -or [version]$Agent.version -lt [version]$Config.MinAgentVersion) {
        throw "Windows Server 2016 ESU requires Azure Connected Machine agent $($Config.MinAgentVersion)+; found '$($Agent.version)'."
    }
}

function Get-Ex3EsuObservation {
    param($Profile, [switch]$RequireEligible)
    if (-not $Profile -or $Profile.esuEligibility -notin 'Eligible','Ineligible','Unknown') {
        throw 'No authoritative ESU eligibility returned by Azure Resource Manager.'
    }
    if ($RequireEligible -and ($Profile.esuEligibility -ne 'Eligible' -or $Profile.serverType -ne 'Datacenter')) {
        throw "Machine is not ESU-eligible Datacenter in Azure: eligibility='$($Profile.esuEligibility)', serverType='$($Profile.serverType)'."
    }
    [pscustomobject]@{
        Eligibility = $Profile.esuEligibility
        ServerType = $Profile.serverType
        KeyState = $Profile.esuKeyState
        Assignment = $Profile.licenseAssignmentState
    }
}

function Format-Ex3TagArgument {
    param([hashtable]$Tags)
    if (-not $Tags -or $Tags.Count -eq 0) { return '' }
    $pairs = foreach ($k in ($Tags.Keys | Sort-Object)) {
        $v = "$($Tags[$k])"
        if ($k -match '[\s,"'']' -or $v -match '[\s,"'']') { throw "Invalid tag key or value for '$k'." }
        "$k=$v"
    }
    $pairs -join ','
}

function Write-Ex3BomFreeJson {
    param([string]$Path, [hashtable]$Data)
    # azcmagent (Viper) rejects UTF-8 BOM (0xEF,0xBB,0xBF) with AZCM0019; write strict BOM-free UTF-8.
    [IO.File]::WriteAllText($Path, ($Data | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
}

# Self-contained guest scriptblock for optional interactive retail activation on m2. Never persists product keys.
function Invoke-Ex3WindowsActivation {
    param([ValidateSet('LAB-W16-02')][string]$Name, [Security.SecureString]$ProductKey)
    $ErrorActionPreference = 'Stop'
    function Get-WindowsProduct {
        $products = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon=FALSE")
        if ($products.Count -ne 1 -or $null -eq $products[0].LicenseStatus) { throw 'Cannot identify one Windows base license.' }
        $products[0]
    }
    function Invoke-LicensingMethod {
        param($Instance, [string]$Method, [hashtable]$Parameters = @{})
        try {
            $result = Invoke-CimMethod -InputObject $Instance -MethodName $Method -Arguments $Parameters
        }
        catch [Microsoft.Management.Infrastructure.CimException] {
            throw ('Windows {0} failed (HRESULT 0x{1:X8}). Check Software Protection logs.' -f $Method, $_.Exception.HResult)
        }
        if ($null -eq $result.ReturnValue) { throw "Windows $Method returned no result." }
        if ($result.ReturnValue -ne 0) { throw ('Windows {0} failed (0x{1:X8}).' -f $Method, $result.ReturnValue) }
    }

    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.CSName -ne $Name -or $os.BuildNumber -ne '14393' -or $os.OperatingSystemSKU -ne 8) {
        throw "Expected $Name running converted Windows Server 2016 Datacenter (SKU 8)."
    }
    $product = Get-WindowsProduct
    if ($product.LicenseStatus -ne 1 -and $null -ne $ProductKey) {
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
            throw 'Servicing restart pending. No product key installed.'
        }
        $service = Get-CimInstance SoftwareLicensingService
        try {
            $text = [pscredential]::new('Windows', $ProductKey).GetNetworkCredential().Password.Trim().ToUpperInvariant()
            if (-not [regex]::IsMatch($text, '\A[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\z')) {
                throw 'Expected one product key in five groups of five alphanumeric characters.'
            }
            $suffix = $text.Split('-')[-1]
            Invoke-LicensingMethod $service InstallProductKey @{ ProductKey = $text }
        }
        finally { $text = $null }
        Invoke-LicensingMethod $service RefreshLicenseStatus
        $product = Get-WindowsProduct
        if ($product.ProductKeyChannel -ne 'Retail' -or $product.PartialProductKey -ne $suffix) {
            throw 'Installed key did not match expected Retail channel and key suffix; stopping.'
        }
        if ($product.LicenseStatus -ne 1) {
            Invoke-LicensingMethod $product Activate
            Invoke-LicensingMethod $service RefreshLicenseStatus
            $product = Get-WindowsProduct
        }
        if ($product.LicenseStatus -ne 1 -or $product.ProductKeyChannel -ne 'Retail' -or $product.PartialProductKey -ne $suffix) {
            throw "Retail activation not confirmed (LicenseStatus=$($product.LicenseStatus))."
        }
    }
    @{ LicenseStatus = $product.LicenseStatus; Channel = $product.ProductKeyChannel }
}

function Write-Ex3Evidence {
    param(
        [string]$Directory,
        [string]$Server,
        [string]$Check,
        [ValidateSet('PASS','FAIL','PENDING')][string]$Result,
        $Detail
    )
    $now = [datetime]::UtcNow
    $record = [ordered]@{ Timestamp = $now.ToString('o'); Server = $Server; Check = $Check; Result = $Result; Detail = $Detail }
    $file = '{0:yyyyMMddTHHmmssfffffffZ}-{1}-{2}.json' -f $now, $Server, $Check
    $record | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $Directory $file) -Encoding UTF8
    Write-Host "$($record.Timestamp) $Server $Check $Result $file"
}

function Invoke-Ex3Check {
    param([string]$Directory, [string]$Server, [string]$Check, [scriptblock]$Action)
    try {
        $detail = & $Action
        if ($null -eq $detail) { throw "No evidence returned for $Check." }
        $result = if ($detail.Pending) { 'PENDING' } else { 'PASS' }
        Write-Ex3Evidence $Directory $Server $Check $result $detail
    }
    catch {
        Write-Ex3Evidence $Directory $Server $Check FAIL "$($_.Exception.Message) $($_.ScriptStackTrace)"
        throw
    }
}
