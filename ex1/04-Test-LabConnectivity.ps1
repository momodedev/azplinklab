#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 04: validates the nested lab network (design sections 5.3, 8.2 and 10.2).
.DESCRIPTION
    Host view       : VM running + heartbeat, ping, TCP 22 (Linux) / 3389 (Windows), Hyper-V KVP addresses.
    Windows guests  : (PowerShell Direct) ping gateway and peers, TCP 22 to the Linux sources (SSH discovery
                      and push installation), DNS, outbound HTTPS, clock skew against the host.
    Linux guests    : (SSH) ping gateway and peers, DNS, outbound HTTPS, sshd and firewalld state, clock skew,
                      NTP state, and the replication appliance ports 443/9443, which stay INFO until
                      DRInstaller.ps1 has been run on LAB-REPLICATION (design phase 6).
    Results are saved to <LabRoot>\evidence\connectivity-<timestamp>.json. Exit code 1 when a check fails.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    # Limits the VMs tested as sources; all running lab VMs are still used as targets.
    [string[]]$VMName,
    [Security.SecureString]$GuestPassword
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '04-connectivity' -Config $config
$rows = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param([string]$Source, [string]$Test, [string]$Target, [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')][string]$Status, [string]$Detail = '')
    if ($Detail.Length -gt 70) { $Detail = $Detail.Substring(0, 67) + '...' }
    $rows.Add([pscustomobject]@{ Source = $Source; Test = $Test; Target = $Target; Status = $Status; Detail = $Detail })
    $level = if ($Status -eq 'INFO') { 'DEBUG' } else { $Status }
    Write-LabLog ('{0} {1} {2} -> {3}: {4}' -f $Status, $Source, $Test, $Target, $Detail) -Level $level
}

function Get-SkewStatus {
    param([double]$Seconds)
    if ([math]::Abs($Seconds) -le [double]$config.Validation.MaxClockSkewSeconds) { 'PASS' } else { 'FAIL' }
}

function Measure-ClockSkew {
    # Guest clock minus host clock, from the sample with the shortest round trip (least midpoint error).
    param([Parameter(Mandatory)][scriptblock]$GetGuestUnixSeconds)
    $best = $null
    foreach ($attempt in 1..3) {
        # UtcNow has ~15 ms granularity in .NET Framework; the Stopwatch gives a precise round trip.
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $before = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
        $guest = [double](& $GetGuestUnixSeconds)
        $roundTrip = $clock.Elapsed.TotalSeconds
        $sample = [pscustomobject]@{ RoundTrip = $roundTrip; Skew = $guest - ($before + $roundTrip / 2) }
        if (-not $best -or $sample.RoundTrip -lt $best.RoundTrip) { $best = $sample }
    }
    $best
}

# Runs inside the Windows guests over PowerShell Direct.
$windowsProbe = {
    param([hashtable]$P)
    $ErrorActionPreference = 'Continue'
    function Test-Tcp([string]$Address, [int]$Port) {
        $client = New-Object Net.Sockets.TcpClient
        try {
            $async = $client.BeginConnect($Address, $Port, $null, $null)
            if (-not $async.AsyncWaitHandle.WaitOne(3000)) { return $false }
            $client.EndConnect($async)
            $true
        }
        catch { $false }
        finally { $client.Close() }
    }
    function Test-Ping([string]$Address) {
        $ping = New-Object Net.NetworkInformation.Ping
        try {
            foreach ($attempt in 1..3) { try { if ($ping.Send($Address, 1500).Status -eq 'Success') { return $true } } catch { } }
            $false
        }
        finally { $ping.Dispose() }
    }
    $results = New-Object System.Collections.Generic.List[object]
    # Guest-to-host (design 5.3 item 1): ICMP first, then TCP because the host firewall may drop ICMP echo.
    if (Test-Ping $P.Gateway) { $results.Add([pscustomobject]@{ Test = 'Gateway (host) reachable'; Target = $P.Gateway; Ok = $true; Detail = 'ICMP echo' }) }
    elseif (Test-Tcp $P.Gateway $P.GatewayTcpPort) { $results.Add([pscustomobject]@{ Test = 'Gateway (host) reachable'; Target = $P.Gateway; Ok = $true; Detail = "TCP $($P.GatewayTcpPort), ICMP echo dropped by host firewall" }) }
    else { $results.Add([pscustomobject]@{ Test = 'Gateway (host) reachable'; Target = $P.Gateway; Ok = $false; Detail = 'no ICMP or TCP response' }) }
    foreach ($peer in $P.Peers) {
        $results.Add([pscustomobject]@{ Test = 'Ping peer'; Target = "$($peer.Name) $($peer.IPAddress)"; Ok = (Test-Ping $peer.IPAddress); Detail = '' })
    }
    foreach ($peer in $P.SshTargets) {
        $results.Add([pscustomobject]@{ Test = 'TCP 22 (SSH)'; Target = "$($peer.Name) $($peer.IPAddress)"; Ok = (Test-Tcp $peer.IPAddress 22); Detail = '' })
    }
    foreach ($name in $P.DnsNames) {
        try {
            $answers = @(Resolve-DnsName -Name $name -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.IPAddress })
            $results.Add([pscustomobject]@{ Test = 'DNS'; Target = $name; Ok = ($answers.Count -gt 0); Detail = (($answers | Select-Object -First 2 | ForEach-Object { $_.IPAddress }) -join ',') })
        }
        catch { $results.Add([pscustomobject]@{ Test = 'DNS'; Target = $name; Ok = $false; Detail = $_.Exception.Message }) }
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    foreach ($url in $P.HttpsUrls) {
        $ok = $false
        try {
            $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop
            $ok = $true
            $detail = "HTTP $([int]$response.StatusCode)"
        }
        catch {
            # Any HTTP status (400/401/404...) still proves DNS, routing, NAT and TLS work.
            $webResponse = $_.Exception.Response
            if ($webResponse) { $ok = $true; $detail = "HTTP $([int]$webResponse.StatusCode)" } else { $detail = $_.Exception.Message }
        }
        $results.Add([pscustomobject]@{ Test = 'HTTPS'; Target = $url; Ok = $ok; Detail = $detail })
    }
    [pscustomobject]@{ Results = $results; TimeSource = ((& w32tm.exe /query /source 2>&1 | Out-String).Trim()) }
}

function Get-LinuxProbeScript {
    param([object[]]$Peers, [hashtable]$Replication, [int]$GatewayTcpPort)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(@'
check() {
  name="$1"; target="$2"; shift 2
  out=$("$@" 2>&1); rc=$?
  detail=$(printf '%s' "$out" | tail -n 1 | tr '|' '/' | cut -c1-120)
  if [ $rc -eq 0 ]; then state=OK; else state=FAIL; detail="rc=$rc $detail"; fi
  echo "RESULT|$name|$target|$state|$detail"
}
'@)
    $lines.Add(('check "Gateway (host) reachable" {0} bash -c ''if ping -c 2 -W 2 {0} >/dev/null 2>&1; then echo "ICMP echo"; elif timeout 3 bash -c "echo > /dev/tcp/{0}/{1}" 2>/dev/null; then echo "TCP {1}, ICMP echo dropped by host firewall"; else echo "no ICMP or TCP response"; exit 1; fi''' -f $config.Network.Gateway, $GatewayTcpPort))
    foreach ($peer in $Peers) { $lines.Add(('check "Ping peer" "{0} {1}" ping -c 2 -W 2 {1}' -f $peer.Name, $peer.IPAddress)) }
    foreach ($name in $config.Validation.DnsProbeNames) { $lines.Add(('check DNS {0} getent hosts {0}' -f $name)) }
    foreach ($url in $config.Validation.HttpsProbeUrls) {
        $lines.Add(('check HTTPS {0} curl -sS -o /dev/null -w "HTTP %{{http_code}}" --max-time 20 {0}' -f $url))
    }
    $lines.Add('check sshd active systemctl is-active sshd')
    $lines.Add('check "firewalld ssh" firewalld bash -c ''if systemctl -q is-active firewalld; then firewall-cmd --list-services | grep -qw ssh && echo "ssh service allowed"; else echo "firewalld inactive"; fi''')
    if ($Replication) {
        foreach ($port in $config.Validation.AppliancePorts) {
            $lines.Add(('check "Appliance TCP {1}" "{2} {0}:{1}" timeout 5 bash -c ''echo > /dev/tcp/{0}/{1}''' -f $Replication.IPAddress, $port, $Replication.Name))
        }
    }
    $lines.Add('echo "NTP|$( (timedatectl show -p NTPSynchronized --value 2>/dev/null) || (timedatectl status | grep -i synchronized | sed ''s/^ *//'') )"')
    $lines -join "`n"
}

$exitCode = 0
try {
    $allDefinitions = @($config.VirtualMachines)
    $sources = @(Get-LabVMDefinition -Config $config -Name $VMName)
    $running = @($allDefinitions | Where-Object { $vm = Get-VM -Name $_.Name -ErrorAction SilentlyContinue; $vm -and $vm.State -eq 'Running' })
    $credential = $null
    $gatewayTcpPort = [int]$config.Validation.GatewayTcpPort
    if ($gatewayTcpPort -le 0) {
        $gatewayTcpPort = [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').PortNumber
    }

    # Host view ---------------------------------------------------------------------------------------
    foreach ($definition in $sources) {
        $name = $definition.Name
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if (-not $vm) { Add-Result 'host' 'VM exists' $name 'FAIL' 'not deployed'; continue }
        if ($vm.State -ne 'Running') { Add-Result 'host' 'VM running' $name 'FAIL' "state $($vm.State)"; continue }
        $heartbeat = (Get-VMIntegrationService -VMName $name -Name 'Heartbeat').PrimaryStatusDescription
        Add-Result 'host' 'VM running' $name 'PASS' ('uptime {0:N0} min, heartbeat {1}' -f $vm.Uptime.TotalMinutes, $heartbeat)
        $status = if (Test-LabPing -Address $definition.IPAddress -Count 3) { 'PASS' } else { 'FAIL' }
        Add-Result 'host' 'Ping' "$name $($definition.IPAddress)" $status
        $port = if ($definition.OsFamily -eq 'Linux') { 22 } else { 3389 }
        $status = if (Test-LabTcpPort -ComputerName $definition.IPAddress -Port $port) { 'PASS' } else { 'FAIL' }
        Add-Result 'host' "TCP $port" "$name $($definition.IPAddress)" $status
        $reported = @((Get-VMNetworkAdapter -VMName $name).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
        $status = if ($reported -contains $definition.IPAddress) { 'PASS' } else { 'WARN' }
        Add-Result 'host' 'KVP-reported IPv4' $name $status ($reported -join ',')
    }

    $replication = $allDefinitions | Where-Object { $_.Role -eq 'ReplicationAppliance' } | Select-Object -First 1
    foreach ($definition in $sources) {
        $name = $definition.Name
        if (@($running | Where-Object { $_.Name -eq $name }).Count -eq 0) { continue }
        $peers = @($running | Where-Object { $_.Name -ne $name } | ForEach-Object { @{ Name = $_.Name; IPAddress = $_.IPAddress } })

        if ($definition.OsFamily -eq 'Windows') {
            # Windows guest view ----------------------------------------------------------------------
            if (-not $credential) {
                $password = Resolve-LabSecret -Value $GuestPassword -EnvironmentVariable 'NESTEDLAB_GUEST_PASSWORD' -Prompt 'Guest administrator password'
                $credential = New-Object System.Management.Automation.PSCredential($config.Windows.AdminUser, $password)
            }
            $parameters = @{
                Gateway        = $config.Network.Gateway
                GatewayTcpPort = $gatewayTcpPort
                Peers          = $peers
                SshTargets     = @($running | Where-Object { $_.OsFamily -eq 'Linux' } | ForEach-Object { @{ Name = $_.Name; IPAddress = $_.IPAddress } })
                DnsNames       = @($config.Validation.DnsProbeNames)
                HttpsUrls      = @($config.Validation.HttpsProbeUrls)
            }
            $session = $null
            try {
                # One session for all calls: PowerShell Direct session setup would otherwise skew the clock sample.
                $session = New-PSSession -VMName $name -Credential $credential
                $probe = Invoke-Command -Session $session -ScriptBlock $windowsProbe -ArgumentList $parameters
                foreach ($result in $probe.Results) {
                    $status = if ($result.Ok) { 'PASS' } else { 'FAIL' }
                    Add-Result $name $result.Test $result.Target $status ([string]$result.Detail)
                }
                $sample = Measure-ClockSkew { Invoke-Command -Session $session -ScriptBlock { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 } }
                Add-Result $name 'Clock skew vs host' 'UTC' (Get-SkewStatus $sample.Skew) ('{0:N2}s (rtt {1:N0} ms), source {2}' -f $sample.Skew, ($sample.RoundTrip * 1000), $probe.TimeSource)
            }
            catch { Add-Result $name 'PowerShell Direct' $name 'FAIL' $_.Exception.Message }
            finally { if ($session) { Remove-PSSession -Session $session } }
        }
        else {
            # Linux guest view ------------------------------------------------------------------------
            try {
                $output = (Invoke-LabSsh -Config $config -IPAddress $definition.IPAddress -Script (Get-LinuxProbeScript -Peers $peers -Replication $replication -GatewayTcpPort $gatewayTcpPort) -TimeoutSec 300 -IgnoreExitCode).StdOut
                foreach ($line in ($output -split "`n")) {
                    $line = $line.Trim()
                    if ($line -like 'RESULT|*') {
                        $parts = $line.Split('|')
                        $ok = $parts[3] -eq 'OK'
                        if ($parts[1] -like 'Appliance TCP*') {
                            $note = if ($ok) { 'open' } else { 'closed; expected until DRInstaller.ps1 runs (phase 6)' }
                            Add-Result $name $parts[1] $parts[2] 'INFO' $note
                        }
                        else {
                            $status = if ($ok) { 'PASS' } else { 'FAIL' }
                            Add-Result $name $parts[1] $parts[2] $status $parts[4]
                        }
                    }
                    elseif ($line -like 'NTP|*') {
                        $ntp = $line.Substring(4)
                        $status = if ($ntp -match 'yes') { 'PASS' } else { 'WARN' }
                        Add-Result $name 'NTP synchronized' 'chronyd' $status $ntp
                    }
                }
                $address = $definition.IPAddress
                $sample = Measure-ClockSkew { [double]::Parse((Invoke-LabSsh -Config $config -IPAddress $address -Script 'date -u +%s.%N').StdOut.Trim(), [Globalization.CultureInfo]::InvariantCulture) }
                Add-Result $name 'Clock skew vs host' 'UTC' (Get-SkewStatus $sample.Skew) ('{0:N2}s (rtt {1:N0} ms)' -f $sample.Skew, ($sample.RoundTrip * 1000))
            }
            catch { Add-Result $name 'SSH' $definition.IPAddress 'FAIL' $_.Exception.Message }
        }
    }

    $evidenceRoot = Join-Path $config.LabRoot 'evidence'
    if (-not (Test-Path -LiteralPath $evidenceRoot)) { New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null }
    $evidenceFile = Join-Path $evidenceRoot ('connectivity-{0}.json' -f (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
    $rows.ToArray() | ConvertTo-Json | Set-Content -LiteralPath $evidenceFile -Encoding UTF8

    Write-LabTable -InputObject $rows.ToArray() -Property Source, Test, Target, Status, Detail
    $failed = @($rows | Where-Object { $_.Status -eq 'FAIL' }).Count
    Write-LabLog ('Connectivity summary: {0} PASS, {1} WARN, {2} FAIL, {3} INFO. Evidence: {4}' -f @($rows | Where-Object { $_.Status -eq 'PASS' }).Count,
        @($rows | Where-Object { $_.Status -eq 'WARN' }).Count, $failed, @($rows | Where-Object { $_.Status -eq 'INFO' }).Count, $evidenceFile) -Level $(if ($failed) { 'FAIL' } else { 'PASS' })
    if ($failed -gt 0) { $exitCode = 1 }
}
catch {
    Write-LabLog "Connectivity validation aborted: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
