#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

function Get-ArcLabPlan {
    param([hashtable]$Config, [object[]]$Nats, [switch]$IncludeWave, [switch]$ExcludedOnly)

    if ($ExcludedOnly -and (-not $Nats.Count -or $IncludeWave)) { throw 'Use -ExcludedOnly by itself on an existing lab network.' }
    if ($Nats.Count -gt 1) { throw 'Multiple WinNAT prefixes found; inspect the host. No NATs will be changed.' }
    $shared = $false
    if ($Nats.Count) {
        $nat = $Nats[0]
        if (-not $nat.Active) { throw "Inactive WinNAT: $($nat.Name)" }
        switch ($nat.InternalIPInterfaceAddressPrefix) {
            '192.168.0.0/24' { $shared = $true }
            '10.77.0.0/24' {
                if ($nat.Name -ne 'CSC-LAB-NAT') { throw 'The design prefix belongs to another NAT.' }
            }
            default { throw "Unexpected WinNAT prefix $($nat.InternalIPInterfaceAddressPrefix); refusing to replace it." }
        }
    }
    $prefix = if ($shared) { '192.168.0' } else { '10.77.0' }
    $switchName = if ($shared) { 'InternalNAT' } else { 'LAB-NAT' }
    $guests = foreach ($definition in $Config.Guests) {
        if ($definition.Role -eq 'Wave' -and -not ($IncludeWave -or $ExcludedOnly)) { continue }
        $vm = $definition.Clone()
        $suffix = if ($shared) { $vm.SharedOctet } else { $vm.Octet }
        $vm.IP = "$prefix.$suffix"
        $vm
    }
    if (@($guests.IP | Sort-Object -Unique).Count -ne $guests.Count) { throw 'Duplicate lab address.' }
    $plan = @{
        Switch = $switchName; Prefix = "$prefix.0/24"; Gateway = "$prefix.1"; CreateNat = -not $Nats.Count
        Guests = $guests; DNS = $guests[0].IP; WsusIP = $guests[1].IP
    }
    if ($ExcludedOnly) {
        $plan.Guests = @($guests | Where-Object Role -eq Wave)
        if ($plan.Guests.Count -ne 1 -or $plan.Guests[0].Name -ne 'LAB-W16-03') { throw 'Expected only LAB-W16-03 as the excluded guest.' }
    }
    $plan
}

function Assert-ArcLabVM {
    param($VM, [hashtable]$Guest, [hashtable]$Plan)
    if ($VM.Name -ne $Guest.Name -or $VM.Notes -ne "CSC-ArcLab/ex2 $($Guest.IP)" -or $VM.Generation -ne 2) {
        throw "Foreign VM or changed network: $($Guest.Name). No adoption or rebuild."
    }
    if (@($VM.NetworkAdapters).Count -ne 1 -or $VM.NetworkAdapters[0].SwitchName -ne $Plan.Switch) {
        throw "$($Guest.Name) is not isolated to $($Plan.Switch)."
    }
}

function Assert-WsusPolicy {
    param($Policy, [string]$Url, $Before)
    $expected = @{ WUServer = $Url; WUStatusServer = $Url; UseWUServer = 1; AUOptions = 2; NoAutoUpdate = 0; NoAutoRebootWithLoggedOnUsers = 1 }
    foreach ($key in $expected.Keys) {
        if ($null -eq $Policy.$key -or $Policy.$key -ne $expected[$key]) {
            throw "Invalid WSUS policy $key='$($Policy.$key)' (expected '$($expected[$key])')."
        }
        if ($Before -and $Before.$key -ne $Policy.$key) { throw "WSUS policy drift: $key" }
    }
}

function Assert-ArcAgent {
    param($Agent, [hashtable]$Config, [string]$Name)
    $id = "/subscriptions/$($Config.Subscription)/resourceGroups/$($Config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/$Name"
    if ($Agent.status -ne 'Connected' -or $Agent.resourceId -ne $id -or $Agent.location -ne $Config.Region) {
        throw "Unexpected Arc registration: $($Agent.status) $($Agent.resourceId) $($Agent.location)"
    }
    if (-not $Agent.version -or [version]$Agent.version -lt [version]'1.62') {
        throw "Windows Server 2016 ESU requires agent 1.62 or newer; found '$($Agent.version)'."
    }
}

function Get-EsuObservation {
    param($Profile)
    if (-not $Profile -or $Profile.esuEligibility -notin 'Eligible','Ineligible','Unknown') {
        throw 'No authoritative ESU eligibility returned. Do not infer absence of entitlement.'
    }
    $negative = if ($Profile.licenseAssignmentState -eq 'Assigned' -or $Profile.esuKeyState -eq 'Active') { 'NOT_APPLICABLE' }
    elseif ($Profile.licenseAssignmentState -eq 'NotAssigned') { 'PASS' }
    else { 'INCONCLUSIVE' }
    [pscustomobject]@{
        Eligibility = $Profile.esuEligibility; KeyState = $Profile.esuKeyState
        Assignment = $Profile.licenseAssignmentState; N05 = $negative
    }
}

function Get-ArcEditionAction {
    param($State)
    if ($State.DomainRole -ge 4) { throw 'Evaluation conversion is not supported on a domain controller.' }
    if ($State.DomainRole -ne 3) { throw 'Expected a domain member server.' }
    if ("$($State.Build)" -ne '14393') { throw "Expected Server 2016 build 14393; found '$($State.Build)'." }
    if ($State.RebootPending) { throw 'Servicing is pending. Inspect the guest and any previous DISM failure before restarting.' }
    switch ($State.Edition) {
        'ServerDatacenter' { 'None' }
        'ServerDatacenterEval' {
            if (@($State.Targets) -notcontains 'ServerDatacenter') { throw 'DISM does not offer ServerDatacenter as a target edition.' }
            if ($State.UBR -eq 693 -and -not $State.EditionLicensePresent) {
                throw 'Build 14393.693 is missing the Datacenter license text required by DISM. Service the image or use licensed installation media.'
            }
            'Convert'
        }
        default { throw "Unsupported edition '$($State.Edition)'; expected ServerDatacenterEval." }
    }
}

# Sent to the guest through PowerShell Direct. Without a key this is a read-only preflight.
function Invoke-ArcWindowsActivation {
    param([ValidateSet('LAB-W16-01','LAB-W16-03')][string]$Name, [Security.SecureString]$ProductKey)
    $ErrorActionPreference = 'Stop'
    function Get-WindowsProduct {
        $products = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon=FALSE")
        if ($products.Count -ne 1 -or $null -eq $products[0].LicenseStatus) { throw 'Cannot identify one Windows base license.' }
        $products[0]
    }
    function Invoke-LicensingMethod {
        param($Instance,[string]$Method,[hashtable]$Parameters = @{})
        try {
            $result = Invoke-CimMethod -InputObject $Instance -MethodName $Method -Arguments $Parameters
        }
        catch [Microsoft.Management.Infrastructure.CimException] {
            throw ('Windows {0} failed (HRESULT 0x{1:X8}). Check the guest Software Protection logs.' -f $Method,$_.Exception.HResult)
        }
        if ($null -eq $result.ReturnValue) { throw "Windows $Method returned no result." }
        if ($result.ReturnValue -ne 0) { throw ('Windows {0} failed (0x{1:X8}).' -f $Method,$result.ReturnValue) }
    }

    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.CSName -ne $Name -or $os.BuildNumber -ne '14393' -or $os.OperatingSystemSKU -ne 8) {
        throw "Expected $Name running non-evaluation Windows Server 2016 Datacenter."
    }
    $product = Get-WindowsProduct
    if ($product.LicenseStatus -ne 1 -and $null -ne $ProductKey) {
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
            throw 'Servicing restart pending. No product key installed.'
        }
        $service = Get-CimInstance SoftwareLicensingService
        try {
            $text = [pscredential]::new('Windows',$ProductKey).GetNetworkCredential().Password.Trim().ToUpperInvariant()
            if (-not [regex]::IsMatch($text,'\A[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\z')) { throw 'Expected one product key in five groups of five characters.' }
            $suffix = $text.Split('-')[-1]
            Invoke-LicensingMethod $service InstallProductKey @{ ProductKey = $text }
        }
        finally { $text = $null }
        Invoke-LicensingMethod $service RefreshLicenseStatus
        $product = Get-WindowsProduct
        if ($product.ProductKeyChannel -ne 'Retail' -or $product.PartialProductKey -ne $suffix) {
            throw 'The installed Windows key did not match the requested retail channel and key suffix. Activation stopped.'
        }
        if ($product.LicenseStatus -ne 1) {
            Invoke-LicensingMethod $product Activate
            Invoke-LicensingMethod $service RefreshLicenseStatus
            $product = Get-WindowsProduct
        }
        if ($product.LicenseStatus -ne 1 -or $product.ProductKeyChannel -ne 'Retail' -or $product.PartialProductKey -ne $suffix) {
            throw "Retail activation not confirmed (LicenseStatus=$($product.LicenseStatus)). Check Windows licensing on $Name."
        }
    }
    @{ LicenseStatus = $product.LicenseStatus; Channel = $product.ProductKeyChannel }
}

function Write-ArcEvidence {
    param([string]$Directory, [string]$Server, [string]$Check,
        [ValidateSet('PASS','FAIL','PENDING')][string]$Result, $Detail)
    $now = [datetime]::UtcNow
    $record = [ordered]@{ Timestamp = $now.ToString('o'); Server = $Server; Check = $Check; Result = $Result; Detail = $Detail }
    $file = '{0:yyyyMMddTHHmmssfffffffZ}-{1}-{2}.json' -f $now,$Server,$Check
    $record | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $Directory $file) -Encoding UTF8
    Write-Host "$($record.Timestamp) $Server $Check $Result $file"
}

function Invoke-ArcCheck {
    param([string]$Directory, [string]$Server, [string]$Check, [scriptblock]$Action)
    try {
        $detail = & $Action
        if ($null -eq $detail) { throw "No evidence returned for $Check." }
        $result = if ($detail.Pending) { 'PENDING' } else { 'PASS' }
        Write-ArcEvidence $Directory $Server $Check $result $detail
    }
    catch {
        Write-ArcEvidence $Directory $Server $Check FAIL "$($_.Exception.Message) $($_.ScriptStackTrace)"
        throw
    }
}
