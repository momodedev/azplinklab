#Requires -Version 5.1
<#
.SYNOPSIS
    Moves the Remote Desktop listener of an Azure Windows VM to a new port (default: m2 -> 6666), opens the port
    in every network security group on the path, and proves that RDP works end to end on the new port.
.DESCRIPTION
    Runs on a workstation with Azure CLI signed in. The in-guest part uses Azure Run Command, so it works even
    when RDP is unreachable and no management port has to be opened.
      1. Discovers the VM, its primary NIC, the public IP, the NIC NSG and the subnet NSG; checks that the VM is
         running and its guest agent is ready.
      2. Adds an inbound Allow rule for the port to each NSG that does not already allow it. The priority is the
         first free multiple of 10 from 110 that still precedes every Deny rule matching the port.
      3. Confirms the NIC's effective security rules allow TCP <port> from the Internet before anything in the
         guest changes.
      4. In the guest: Windows Firewall rules for TCP and UDP <port> (all profiles), RDP-Tcp PortNumber, restart of
         Remote Desktop Services, and a wait for the listener. The guest reverts by itself if the listener does not
         come up on the new port.
      5. From this workstation: TCP connect, RDP negotiation and TLS handshake on <public IP>:<port>
         (Test-RdpEndpoint.ps1). If that keeps failing, the listener is moved back to the previous port unless
         -NoRollback is given. NSG and firewall rules are kept.
    Existing NSG and firewall rules (for example the "3389" rules) are never changed or removed. Restarting Remote
    Desktop Services drops active RDP connections; the sessions stay logged on and can be reconnected on the new port.
.EXAMPLE
    .\Set-AzVmRdpPort.ps1 -WhatIf          # discovery and plan only
.EXAMPLE
    .\Set-AzVmRdpPort.ps1                  # m2 -> 6666
.EXAMPLE
    .\Set-AzVmRdpPort.ps1 -Port 3389       # move the listener back to the default port
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc',
    [string]$VMName = 'm2',
    [string]$Subscription,
    [ValidateRange(1, 65535)][int]$Port = 6666,
    # Source of the new NSG rule. '*' mirrors the existing "3389" rules; prefer your public IP (/32) where possible.
    [string]$SourceAddressPrefix = '*',
    # '*' allows the RDP TCP and UDP transports; 'Tcp' allows TCP only.
    [ValidateSet('*', 'Tcp')][string]$Protocol = '*',
    # Default follows the Azure portal convention for this rule type: AllowAnyCustom<Port>Inbound.
    [string]$RuleName,
    [ValidateRange(100, 4096)][int]$Priority,
    [ValidateRange(30, 1800)][int]$VerifyTimeoutSec = 180,
    [switch]$NoRollback
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
if (-not $RuleName) { $RuleName = "AllowAnyCustom$($Port)Inbound" }
$tester = Join-Path $PSScriptRoot 'Test-RdpEndpoint.ps1'
$az = (Get-Command az.cmd -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $az) { throw 'Azure CLI (az) was not found. Install it and run az login.' }
# Representative Internet client used to evaluate NSG rules when the source is '*'.
$internetProbe = '203.0.113.10'

function Write-Step {
    param([string]$Message, [ValidateSet('INFO', 'PASS', 'WARN', 'FAIL')][string]$Level = 'INFO')
    $color = @{ INFO = 'Gray'; PASS = 'Green'; WARN = 'Yellow'; FAIL = 'Red' }[$Level]
    Write-Host ('[{0}] {1,-4} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message) -ForegroundColor $color
}

function Invoke-Az {
    param([Parameter(Mandatory)][string[]]$Arguments, [switch]$AllowFailure, [int]$TimeoutSec = 900)
    $all = @($Arguments) + @('--only-show-errors', '--output', 'json')
    if ($Subscription) { $all += @('--subscription', $Subscription) }
    $result = Invoke-LabNative -FilePath $az -ArgumentList $all -TimeoutSec $TimeoutSec -IgnoreExitCode -DisplayCommand ('az ' + ($Arguments[0..2] -join ' '))
    if ($result.ExitCode -ne 0) {
        if ($AllowFailure) { return $null }
        throw ('az {0} failed: {1}' -f ($Arguments[0..2] -join ' '), $result.StdErr.Trim())
    }
    if ($result.StdOut.Trim()) { $result.StdOut | ConvertFrom-Json }
}

#region NSG rule evaluation

function Test-CidrMatch {
    param([string]$Cidr, [string]$Address)
    if ($Cidr -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { return $false }
    $network = $Matches[1]
    $length = 32
    if ($Matches[2]) { $length = [int]$Matches[2] }
    if ($Address -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})') { return $false }
    $toInt = { param($ip) $bytes = ([Net.IPAddress]$ip).GetAddressBytes(); [Array]::Reverse($bytes); [BitConverter]::ToUInt32($bytes, 0) }
    $mask = [uint32]0
    if ($length -gt 0) { $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $length)) }
    ((& $toInt $network) -band $mask) -eq ((& $toInt $Matches[1]) -band $mask)
}

function Test-PrefixMatch {
    # Does any NSG address prefix cover the given address? Service tags: only Internet/'*' cover Internet clients,
    # VirtualNetwork covers the VM's own private address.
    param([object[]]$Prefixes, [string]$Address, [switch]$IsVmAddress)
    foreach ($prefix in @($Prefixes | Where-Object { $_ })) {
        if ($prefix -in '*', 'Any', '0.0.0.0/0') { return $true }
        if ($prefix -eq 'Internet' -and -not $IsVmAddress) { return $true }
        if ($prefix -eq 'VirtualNetwork' -and $IsVmAddress) { return $true }
        if (Test-CidrMatch -Cidr $prefix -Address $Address) { return $true }
    }
    $false
}

function Test-PortMatch {
    param([object[]]$Ranges, [int]$Value)
    foreach ($range in @($Ranges | Where-Object { $_ })) {
        if ($range -eq '*') { return $true }
        if ($range -match '^(\d+)-(\d+)$') { if ($Value -ge [int]$Matches[1] -and $Value -le [int]$Matches[2]) { return $true } }
        elseif ($range -match '^\d+$' -and [int]$range -eq $Value) { return $true }
    }
    $false
}

function Get-InboundDecision {
    # First inbound rule (by priority) that matches TCP <port> from the client to the VM; NSG semantics.
    # -NoMatchAccess is the result when nothing matches ('Deny' for NSGs, 'None' for security admin rules).
    param([object[]]$Rules, [string]$ClientAddress, [string]$VmAddress, [string]$NoMatchAccess = 'Deny')
    $ordered = @($Rules | Where-Object { $_.direction -eq 'Inbound' } | Sort-Object { [int]$_.priority })
    foreach ($rule in $ordered) {
        if ($rule.protocol -notin '*', 'All', 'Tcp') { continue }
        $ports = @($rule.destinationPortRange) + @($rule.destinationPortRanges)
        if (-not (Test-PortMatch -Ranges $ports -Value $Port)) { continue }
        $sources = @($rule.sourceAddressPrefix) + @($rule.sourceAddressPrefixes) + @($rule.expandedSourceAddressPrefix)
        if (-not (Test-PrefixMatch -Prefixes $sources -Address $ClientAddress)) { continue }
        $destinations = @($rule.destinationAddressPrefix) + @($rule.destinationAddressPrefixes) + @($rule.expandedDestinationAddressPrefix)
        if (-not (Test-PrefixMatch -Prefixes $destinations -Address $VmAddress -IsVmAddress)) { continue }
        return [pscustomobject]@{ Access = [string]$rule.access; Rule = ([string]$rule.name -replace '^(default)?[sS]ecurityRules/', ''); Priority = [int]$rule.priority }
    }
    [pscustomobject]@{ Access = $NoMatchAccess; Rule = '(no matching rule)'; Priority = 65500 }
}

function Select-RulePriority {
    param([object[]]$CustomRules, [int]$Before)
    $used = @($CustomRules | Where-Object { $_.direction -eq 'Inbound' } | ForEach-Object { [int]$_.priority })
    if ($Priority) {
        if ($used -contains $Priority) { throw "Priority $Priority is already used by another inbound rule." }
        if ($Priority -ge $Before) { throw "Priority $Priority would be evaluated after the rule that currently decides the port (priority $Before)." }
        return $Priority
    }
    $candidates = @(for ($p = 110; $p -le 4096; $p += 10) { $p }) + @(100..4096)
    foreach ($candidate in $candidates) {
        if ($candidate -ge $Before) { continue }
        if ($used -notcontains $candidate) { return $candidate }
    }
    throw "No free inbound priority below $Before is available."
}

#endregion

# Runs inside the VM through Azure Run Command (as SYSTEM). Prints one RDPPORT-RESULT JSON line.
$guestScript = @'
param([string]$Mode = 'Inspect', [int]$Port = 0, [int]$ListenTimeoutSec = 90)
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$ruleNames = [ordered]@{ TCP = 'RemoteDesktop-CustomPort-TCP-In'; UDP = 'RemoteDesktop-CustomPort-UDP-In' }

function Get-RdpState {
    $servicePid = (Get-CimInstance Win32_Service -Filter "Name='TermService'").ProcessId
    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $servicePid } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $servicePid } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    $firewall = @(foreach ($name in $ruleNames.Values) {
            $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
            if ($rule) { '{0}={1}/{2}' -f $name, ($rule | Get-NetFirewallPortFilter).LocalPort, $rule.Enabled }
        })
    $ErrorActionPreference = 'Continue'
    $sessions = @(qwinsta 2>$null | Where-Object { $_ -match '\s(Active|Disc)\s*$' -or $_ -match '\s(Active|Disc)\s' } |
            Where-Object { $_ -notmatch '^\s*>?services\s' } | ForEach-Object { ($_ -replace '^>', '' -replace '\s+', ' ').Trim() })
    $ErrorActionPreference = 'Stop'
    [ordered]@{
        PortNumber   = [int](Get-ItemProperty -Path $key).PortNumber
        TermService  = [string](Get-Service TermService).Status
        UmRdpService = [string](Get-Service UmRdpService -ErrorAction SilentlyContinue).Status
        TcpListen    = $tcp
        UdpListen    = $udp
        Firewall     = $firewall
        Sessions     = $sessions
        ServicePid   = [int]$servicePid
    }
}

function Set-RdpPort {
    # Returns $true when TermService listens on the port afterwards.
    param([int]$Value)
    $dependents = @(Get-Service TermService).DependentServices | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name }
    Set-ItemProperty -Path $key -Name PortNumber -Value $Value -Type DWord
    Restart-Service -Name TermService -Force
    foreach ($name in $dependents) { Start-Service -Name $name -ErrorAction SilentlyContinue }
    $deadline = (Get-Date).AddSeconds($ListenTimeoutSec)
    do {
        Start-Sleep -Seconds 2
        $state = Get-RdpState
        if ($state.TcpListen -contains $Value) { return $true }
    } while ((Get-Date) -lt $deadline)
    $false
}

$result = [ordered]@{ Mode = $Mode; RequestedPort = $Port; PreviousPort = 0; Changed = $false; RolledBack = $false; Error = '' }
try {
    $before = Get-RdpState
    $result.PreviousPort = $before.PortNumber
    if ($Mode -in 'Apply', 'SetPort') {
        if ($Port -lt 1 -or $Port -gt 65535) { throw "Invalid port $Port." }
        $conflict = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne $before.ServicePid })
        if ($conflict.Count -gt 0) {
            throw ('TCP port {0} is already used by {1}.' -f $Port, (($conflict | ForEach-Object { '{0} (PID {1})' -f (Get-Process -Id $_.OwningProcess).ProcessName, $_.OwningProcess } | Select-Object -Unique) -join ', '))
        }
    }
    if ($Mode -eq 'Apply') {
        foreach ($protocol in $ruleNames.Keys) {
            $name = $ruleNames[$protocol]
            if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) {
                Set-NetFirewallRule -Name $name -Protocol $protocol -LocalPort $Port -Direction Inbound -Action Allow -Profile Any -Enabled True
            }
            else {
                New-NetFirewallRule -Name $name -DisplayName "Remote Desktop - Custom port ($protocol-In)" -Group 'Remote Desktop (custom port)' `
                    -Description 'Inbound rule for the Remote Desktop listener port set by Set-AzVmRdpPort.ps1.' `
                    -Direction Inbound -Action Allow -Protocol $protocol -LocalPort $Port -Profile Any -Enabled True | Out-Null
            }
        }
    }
    if ($Mode -in 'Apply', 'SetPort' -and $before.PortNumber -ne $Port) {
        $result.Changed = $true
        if (-not (Set-RdpPort -Value $Port)) {
            # Keep the machine reachable: return to the previous port when the new listener does not start.
            $result.RolledBack = Set-RdpPort -Value $before.PortNumber
            throw "Remote Desktop Services did not listen on TCP $Port within $ListenTimeoutSec s; reverted to $($before.PortNumber)."
        }
    }
}
catch { $result.Error = $_.Exception.Message }
$after = Get-RdpState
foreach ($name in $after.Keys) { $result[$name] = $after[$name] }
'RDPPORT-RESULT ' + ([pscustomobject]$result | ConvertTo-Json -Compress -Depth 4)
'@

function Invoke-GuestRdp {
    param([Parameter(Mandatory)][ValidateSet('Inspect', 'Apply', 'SetPort')][string]$Mode, [int]$TargetPort = 0)
    $file = Join-Path $env:TEMP ('rdpport-{0}.ps1' -f [guid]::NewGuid())
    [IO.File]::WriteAllText($file, $guestScript, (New-Object Text.UTF8Encoding($false)))
    try {
        $response = Invoke-Az -Arguments @('vm', 'run-command', 'invoke', '--resource-group', $ResourceGroup, '--name', $VMName,
            '--command-id', 'RunPowerShellScript', '--scripts', "@$file", '--parameters', "Mode=$Mode", "Port=$TargetPort")
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue -WhatIf:$false }
    $stdout = (@($response.value) | Where-Object { $_.code -like '*StdOut*' } | ForEach-Object { $_.message }) -join "`n"
    $stderr = (@($response.value) | Where-Object { $_.code -like '*StdErr*' } | ForEach-Object { $_.message }) -join "`n"
    $line = ($stdout -split "`n" | Where-Object { $_ -like 'RDPPORT-RESULT *' } | Select-Object -Last 1)
    if (-not $line) { throw "The guest script returned no result. StdOut: $stdout StdErr: $stderr" }
    $line.Substring('RDPPORT-RESULT '.Length) | ConvertFrom-Json
}

function Test-Rdp {
    param([string]$Address, [int]$TargetPort, [int]$TimeoutSec = 10)
    $output = @(& $tester -ComputerName $Address -Port $TargetPort -TimeoutSec $TimeoutSec)
    $output | Where-Object { $_ -and $_.PSObject.Properties['Healthy'] } | Select-Object -Last 1
}

function Format-Listener {
    param($State)
    'PortNumber={0}; TermService={1}; TCP listen={2}; UDP listen={3}' -f $State.PortNumber, $State.TermService, (@($State.TcpListen) -join ','), (@($State.UdpListen) -join ',')
}

$summary = New-Object System.Collections.Generic.List[object]
function Add-Summary { param([string]$Check, [string]$Status, [string]$Detail) $summary.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail }) }

$exitCode = 0
try {
    # 1. Discovery ---------------------------------------------------------------------------------------
    Write-Step "Discovering $VMName in $ResourceGroup"
    $vm = Invoke-Az -Arguments @('vm', 'show', '--resource-group', $ResourceGroup, '--name', $VMName, '--show-details')
    if ($vm.storageProfile.osDisk.osType -ne 'Windows') { throw "$VMName is not a Windows VM." }
    if ($vm.powerState -ne 'VM running') { throw "$VMName is not running (power state: $($vm.powerState))." }
    $agent = Invoke-Az -Arguments @('vm', 'get-instance-view', '--resource-group', $ResourceGroup, '--name', $VMName, '--query', 'instanceView.vmAgent.statuses[0].displayStatus')
    if ($agent -ne 'Ready') { throw "The VM guest agent is '$agent'; Azure Run Command (needed for the guest change and for rollback) requires 'Ready'." }

    $nicRefs = @($vm.networkProfile.networkInterfaces)
    $nicRef = $nicRefs | Where-Object { $_.primary } | Select-Object -First 1
    if (-not $nicRef) { $nicRef = $nicRefs | Select-Object -First 1 }
    $nic = Invoke-Az -Arguments @('network', 'nic', 'show', '--ids', $nicRef.id)
    $ipConfig = @($nic.ipConfigurations) | Where-Object { $_.primary } | Select-Object -First 1
    if (-not $ipConfig) { $ipConfig = @($nic.ipConfigurations)[0] }
    if (-not $ipConfig.publicIPAddress) { throw "The primary IP configuration of $($nic.name) has no public IP address." }
    $publicIp = (Invoke-Az -Arguments @('network', 'public-ip', 'show', '--ids', $ipConfig.publicIPAddress.id)).ipAddress
    $privateIp = $ipConfig.privateIPAddress
    $subnet = Invoke-Az -Arguments @('network', 'vnet', 'subnet', 'show', '--ids', $ipConfig.subnet.id)
    $nsgIds = @(@($subnet.networkSecurityGroup.id, $nic.networkSecurityGroup.id) | Where-Object { $_ } | Sort-Object -Unique)
    Write-Step ("VM {0}: public {1}, private {2}, NIC {3}, NSGs: {4}" -f $VMName, $publicIp, $privateIp, $nic.name, (($nsgIds | ForEach-Object { ($_ -split '/')[-1] }) -join ', '))

    $clientAddress = $internetProbe
    if ($SourceAddressPrefix -notin '*', 'Internet', 'Any', '0.0.0.0/0') { $clientAddress = ($SourceAddressPrefix -split '/')[0] }

    $guest = Invoke-GuestRdp -Mode Inspect
    $previousPort = [int]$guest.PortNumber
    Write-Step ("Guest now: {0}" -f (Format-Listener $guest))
    if ($previousPort -eq $Port) { Write-Step "RDP already uses port $Port; the script verifies and repairs the path." }

    # 2. NSG rules ---------------------------------------------------------------------------------------
    foreach ($nsgId in $nsgIds) {
        $nsg = Invoke-Az -Arguments @('network', 'nsg', 'show', '--ids', $nsgId)
        $scope = if ($nsgId -eq $subnet.networkSecurityGroup.id) { 'subnet' } else { 'NIC' }
        $rules = @($nsg.securityRules) + @($nsg.defaultSecurityRules)
        $decision = Get-InboundDecision -Rules $rules -ClientAddress $clientAddress -VmAddress $privateIp
        if ($decision.Access -eq 'Allow') {
            Write-Step "NSG $($nsg.name) ($scope) already allows TCP $Port via rule '$($decision.Rule)' (priority $($decision.Priority))" -Level PASS
            Add-Summary "NSG $($nsg.name) ($scope)" 'PASS' "already allowed by '$($decision.Rule)'"
            continue
        }
        if (@($nsg.securityRules | Where-Object { $_.name -eq $RuleName }).Count -gt 0) {
            throw "NSG $($nsg.name) already has a rule named '$RuleName' that does not allow TCP $Port (decided by '$($decision.Rule)'). Choose another -RuleName or fix that rule."
        }
        $rulePriority = Select-RulePriority -CustomRules @($nsg.securityRules) -Before $decision.Priority
        $target = "$($nsg.name) ($scope NSG)"
        if ($PSCmdlet.ShouldProcess($target, "Create inbound rule '$RuleName': Allow $Protocol port $Port from '$SourceAddressPrefix', priority $rulePriority")) {
            $null = Invoke-Az -Arguments @('network', 'nsg', 'rule', 'create', '--resource-group', $nsg.resourceGroup, '--nsg-name', $nsg.name,
                '--name', $RuleName, '--priority', [string]$rulePriority, '--direction', 'Inbound', '--access', 'Allow', '--protocol', $Protocol,
                '--source-address-prefixes', $SourceAddressPrefix, '--source-port-ranges', '*', '--destination-address-prefixes', '*',
                '--destination-port-ranges', [string]$Port, '--description', "Allow Remote Desktop on custom port $Port - Set-AzVmRdpPort.ps1")
            $refreshed = Invoke-Az -Arguments @('network', 'nsg', 'show', '--ids', $nsgId)
            $check = Get-InboundDecision -Rules (@($refreshed.securityRules) + @($refreshed.defaultSecurityRules)) -ClientAddress $clientAddress -VmAddress $privateIp
            if ($check.Access -ne 'Allow') { throw "NSG $($nsg.name) still does not allow TCP $Port after the rule was added (decided by '$($check.Rule)')." }
            Write-Step "NSG $($nsg.name) ($scope): created '$RuleName' (priority $rulePriority)" -Level PASS
            Add-Summary "NSG $($nsg.name) ($scope)" 'PASS' "created '$RuleName', priority $rulePriority"
        }
    }

    if ($WhatIfPreference) {
        if ($previousPort -ne $Port) { Write-Step "What if: move the RDP listener on $VMName from $previousPort to $Port (restarts Remote Desktop Services) and verify ${publicIp}:$Port" }
    }
    else {
        # 3. Effective rules on the NIC (NSGs and Virtual Network Manager security admin rules) -----------
        $effective = Invoke-Az -Arguments @('network', 'nic', 'list-effective-nsg', '--ids', $nic.id) -AllowFailure -TimeoutSec 300
        if ($effective) {
            $nsgDecisions = @()
            $adminDecisions = @()
            foreach ($association in @($effective.value)) {
                $rulesInScope = @($association.effectiveSecurityRules | Where-Object { $_ })
                if ($association.association.networkManager) {
                    # Admin rules run before NSGs: Deny blocks, AlwaysAllow allows, Allow or no match lets the NSGs decide.
                    $decision = Get-InboundDecision -Rules $rulesInScope -ClientAddress $clientAddress -VmAddress $privateIp -NoMatchAccess 'None'
                    $adminDecisions += $decision
                    $meaning = if ($decision.Access -in 'None', 'Allow') { 'NSGs decide' } else { $decision.Access }
                    $level = if ($decision.Access -eq 'Deny') { 'FAIL' } else { 'PASS' }
                    Write-Step "Effective rules, Virtual Network Manager admin rules: TCP $Port -> $meaning ($($decision.Rule))" -Level $level
                    continue
                }
                $decision = Get-InboundDecision -Rules $rulesInScope -ClientAddress $clientAddress -VmAddress $privateIp
                $nsgName = ([string]$association.networkSecurityGroup.id -split '/')[-1]
                $nsgDecisions += [pscustomobject]@{ Nsg = $nsgName; Access = $decision.Access; Rule = $decision.Rule }
                Write-Step "Effective rules, $($nsgName): TCP $Port -> $($decision.Access) via '$($decision.Rule)'" -Level $(if ($decision.Access -eq 'Allow') { 'PASS' } else { 'FAIL' })
            }
            $adminDeny = @($adminDecisions | Where-Object { $_.Access -eq 'Deny' })
            $adminAlwaysAllow = @($adminDecisions | Where-Object { $_.Access -eq 'AlwaysAllow' })
            $nsgBlocked = @($nsgDecisions | Where-Object { $_.Access -ne 'Allow' })
            if ($adminDeny.Count -gt 0) { throw "A Virtual Network Manager admin rule denies TCP $($Port) ('$($adminDeny[0].Rule)'). The RDP listener was not changed." }
            if ($adminAlwaysAllow.Count -eq 0 -and $nsgBlocked.Count -gt 0) {
                throw "Effective security rules still block TCP $($Port): $(($nsgBlocked | ForEach-Object { "$($_.Nsg) ($($_.Rule))" }) -join '; '). The RDP listener was not changed."
            }
            Add-Summary 'Effective rules (NIC)' 'PASS' ("TCP $Port allowed: {0} NSG(s) allow, {1} admin rule set(s) do not block" -f $nsgDecisions.Count, $adminDecisions.Count)
        }
        else {
            Write-Step 'Effective security rules could not be read; relying on the end-to-end test.' -Level WARN
            Add-Summary 'Effective rules (NIC)' 'WARN' 'not readable'
        }

        # 4. Guest: firewall rules, listener port, service restart ------------------------------------------
        $action = "Move the RDP listener from $previousPort to $Port (restarts Remote Desktop Services)"
        if ($previousPort -eq $Port) { $action = "Ensure firewall rules for TCP/UDP $Port (listener already on $Port, no restart)" }
        if ($PSCmdlet.ShouldProcess($VMName, $action)) {
            Write-Step "Guest: $action"
            $guest = Invoke-GuestRdp -Mode Apply -TargetPort $Port
            if ($guest.Error) { throw "Guest change failed: $($guest.Error) (now: $(Format-Listener $guest))" }
            Write-Step ("Guest after change: {0}" -f (Format-Listener $guest)) -Level PASS
            Add-Summary 'Guest listener' 'PASS' (Format-Listener $guest)
            Add-Summary 'Guest firewall' 'PASS' (@($guest.Firewall) -join '; ')
            Add-Summary 'RDP sessions' 'INFO' ($(if (@($guest.Sessions).Count) { @($guest.Sessions) -join '; ' } else { 'none' }))
        }

        # 5. End-to-end from this workstation ------------------------------------------------------------------
        Write-Step "Testing RDP end to end on ${publicIp}:$Port (up to $VerifyTimeoutSec s)"
        $deadline = (Get-Date).AddSeconds($VerifyTimeoutSec)
        do {
            $probe = Test-Rdp -Address $publicIp -TargetPort $Port
            if ($probe.Healthy) { break }
            Start-Sleep -Seconds 10
        } while ((Get-Date) -lt $deadline)

        if ($probe.Healthy) {
            $detail = 'negotiated {0}, {1}, certificate {2}, {3} ms' -f $probe.SelectedProtocol, $probe.TlsProtocol, $probe.CertificateSubject, $probe.ElapsedMs
            Write-Step "RDP answers on ${publicIp}:$($Port): $detail" -Level PASS
            Add-Summary "End to end ${publicIp}:$Port" 'PASS' $detail
            if ($previousPort -ne $Port) {
                $old = Test-Rdp -Address $publicIp -TargetPort $previousPort -TimeoutSec 5
                $status = if ($old.Healthy) { 'WARN' } else { 'INFO' }
                $text = if ($old.Healthy) { 'still answers' } else { 'no longer answers (expected)' }
                Add-Summary "Old port ${publicIp}:$previousPort" $status $text
            }
        }
        else {
            Write-Step "RDP does not answer on ${publicIp}:$($Port): $($probe.Error)" -Level FAIL
            Add-Summary "End to end ${publicIp}:$Port" 'FAIL' $probe.Error
            $exitCode = 1
            if (-not $NoRollback -and $previousPort -ne $Port) {
                Write-Step "Rolling the listener back to $previousPort so the VM stays reachable (NSG and firewall rules are kept)" -Level WARN
                $guest = Invoke-GuestRdp -Mode SetPort -TargetPort $previousPort
                $back = Test-Rdp -Address $publicIp -TargetPort $previousPort
                $status = if ($back.Healthy) { 'WARN' } else { 'FAIL' }
                Add-Summary 'Rollback' $status ('listener back on {0}; {1}' -f $previousPort, $(if ($back.Healthy) { 'RDP answers again' } else { "RDP check failed: $($back.Error)" }))
            }
        }
    }
}
catch {
    Write-Step (Format-LabError $_) -Level FAIL
    Add-Summary 'Script' 'FAIL' $_.Exception.Message
    $exitCode = 1
}

if ($summary.Count -gt 0) { Write-LabTable -InputObject $summary.ToArray() -Property Check, Status, Detail }
if ($exitCode -eq 0 -and -not $WhatIfPreference) {
    Write-Step "Connect with: mstsc /v:$($publicIp):$Port" -Level PASS
}
exit $exitCode
