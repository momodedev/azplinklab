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
