# Run through Invoke-ArcLab.ps1 on m2.
if ($Step -in 'Baseline','Verify') {
    foreach ($guest in $plan.Guests) {
        if ($PilotOnly -and $guest.Role -ne 'Manual') { continue }
        $name = $guest.Name
        Invoke-ArcCheck $evidence $name $Step {
            $state = Invoke-Guest $name {
                param($guest,$domain,$dcIP,$wsusIP,$excluded)
                $ErrorActionPreference = 'Stop'
                $sys = Get-CimInstance Win32_ComputerSystem
                if ($env:COMPUTERNAME -ne $guest.Name -or $sys.Domain -ne $domain -or -not $sys.PartOfDomain) { throw 'Domain or guest identity mismatch.' }
                $ip = Get-NetIPAddress -IPAddress $guest.IP -AddressFamily IPv4
                if ($ip.AddressState -ne 'Preferred') { throw 'Guest address is not usable.' }
                $result = @{ Domain = $sys.Domain; IP = $ip.IPAddress; Edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID }
                $result.DC = & nltest.exe "/dsgetdc:$domain"
                if ($LASTEXITCODE) { throw "DC lookup failed: $($result.DC)" }
                foreach ($target in "LAB-DC01.$domain","LAB-WSUS01.$domain",'login.microsoftonline.com','management.azure.com') {
                    $ips = @((Resolve-DnsName $target -Type A -DnsOnly).IPAddress | Where-Object { $_ })
                    if (-not $ips -or ($target -like 'LAB-DC01.*' -and $ips -notcontains $dcIP) -or
                        ($target -like 'LAB-WSUS01.*' -and $ips -notcontains $wsusIP)) { throw "Unexpected DNS: $target $ips" }
                    $result[$target] = $ips
                    if ($target -notlike 'LAB-*' -and -not (Test-NetConnection $target -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
                        throw "No HTTPS path to $target."
                    }
                }
                if ($guest.OS -eq 'WS2016') {
                    $gp = & gpupdate.exe /target:computer /force /wait:180
                    if ($LASTEXITCODE) { throw "GPO refresh failed: $gp" }
                    # PowerShell Direct has no interactive user RSoP; query computer scope directly.
                    $result.Gpo = @(Get-CimInstance -Namespace 'root\RSOP\Computer' -ClassName RSOP_GPO |
                        Where-Object { $_.enabled -and $_.filterAllowed -and -not $_.accessDenied } | ForEach-Object Name)
                    if ($result.Gpo -notcontains 'CSC-ArcLab WSUS clients') { throw "WSUS GPO not applied: $gp $($result.Gpo)" }
                    $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
                    $wu = Get-ItemProperty $path
                    $au = Get-ItemProperty "$path\AU"
                    $result.Policy = @{ WUServer = $wu.WUServer; WUStatusServer = $wu.WUStatusServer; UseWUServer = $au.UseWUServer
                        AUOptions = $au.AUOptions; NoAutoUpdate = $au.NoAutoUpdate; NoAutoRebootWithLoggedOnUsers = $au.NoAutoRebootWithLoggedOnUsers }
                    $result.WsusPort = Test-NetConnection "LAB-WSUS01.$domain" -Port 8530 -InformationLevel Quiet -WarningAction SilentlyContinue
                    if (-not $result.WsusPort) { throw 'WSUS 8530 unreachable.' }
                    $result.AgentPresent = Test-Path "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
                    if ($excluded) {
                        $result.ArcService = [bool](Get-Service | Where-Object Name -eq himds)
                        $result.ArcTask = [bool](Get-ScheduledTask | Where-Object {
                            $_.TaskName -match 'Arc Agent Installation|Azure Arc' -or
                            "$($_.Actions.Execute) $($_.Actions.Arguments)" -match 'azcmagent|AzureConnectedMachineAgent|ArcOnboarding|EnableAzureArc'
                        })
                        if ($result.AgentPresent -or $result.ArcService -or $result.ArcTask -or
                            ($result.Gpo -match 'Azure Arc|ArcOnboarding')) { throw 'Unexpected Arc agent, task or onboarding policy on excluded guest.' }
                    }
                }
                $result
            } -Arguments @($guest,$config.Domain,$plan.DNS,$plan.WsusIP,[bool]$ExcludedOnly)
            if ($guest.OS -eq 'WS2016') {
                $snapshot = "$root\before-$name.json"
                if ($Step -eq 'Baseline') {
                    Assert-WsusPolicy $state.Policy $config.WsusUrl
                    if (-not (Test-Path -LiteralPath $snapshot)) {
                        if ($state.AgentPresent) { throw 'Too late for a pre-Arc baseline: agent already present.' }
                        $state.Policy | ConvertTo-Json | Set-Content -LiteralPath $snapshot -Encoding UTF8
                    }
                }
                else {
                    $before = Get-Content -LiteralPath $snapshot -Raw | ConvertFrom-Json
                    Assert-WsusPolicy $state.Policy $config.WsusUrl $before
                    $state.Before = $before
                    $state.Arc = Get-GuestArcStatus $name
                    if ($guest.Role -ne 'Manual' -and "$($state.Gpo)" -notmatch 'Azure Arc Servers Onboarding') {
                        throw 'Onboarding GPO not in computer policy results. Verify before DisableGpo.'
                    }
                }
            }
            $state
        }
    }
    return
}

if ($Step -eq 'Negative') {
    Invoke-ArcCheck $evidence $pilot 'N03' {
        Invoke-Guest $pilot {
            param($address)
            $ErrorActionPreference = 'Stop'
            function Test-WsusPort { Test-NetConnection $address -Port 8530 -InformationLevel Quiet -WarningAction SilentlyContinue }
            $before = Test-WsusPort
            if (-not $before) { throw 'No healthy WSUS baseline.' }
            $rule = New-NetFirewallRule -Name "CSC-WSUS-$([guid]::NewGuid())" -DisplayName 'CSC temporary WSUS experiment' `
                -Direction Outbound -Protocol TCP -RemoteAddress $address -RemotePort 8530 -Action Block
            try { $during = Test-WsusPort }
            finally { $rule | Remove-NetFirewallRule }
            $after = Test-WsusPort
            if ($during -or -not $after) { throw "WSUS isolation failure: $before/$during/$after" }
            @{ Target = $address; Port = 8530; Before = $before; During = $during; After = $after }
        } -Arguments @($plan.WsusIP)
    }
    return
}
if (-not $config.PrivateLinkScope -or -not ($config.PrivateDns.Keys -like '*.his.arc.azure.com') -or
    -not ($config.PrivateDns.Keys -like '*.guestconfiguration.azure.com')) { throw 'Private requires an approved scope and both actual private endpoint DNS mappings.' }
Invoke-ArcCheck $evidence $pilot 'Private' {
    $dns = Invoke-Guest $pilot {
        param($map)
        $ErrorActionPreference = 'Stop'
        foreach ($entry in $map.GetEnumerator()) {
            $actual = @((Resolve-DnsName $entry.Key -Type A -DnsOnly).IPAddress | Where-Object { $_ })
            if ($entry.Value -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -or
                $actual.Count -ne 1 -or $actual[0] -ne $entry.Value -or -not (Test-NetConnection $entry.Key -Port 443 -InformationLevel Quiet)) {
                throw "Expected $($entry.Key) -> $($entry.Value):443, found $actual."
            }
            @{ HostName = $entry.Key; IP = $actual[0]; Port = 443 }
        }
    } -Arguments @($config.PrivateDns)
    $dns | ConvertTo-Json -Depth 2 | Out-Host
    @{ Scope = $config.PrivateLinkScope; DNS = $dns }
}
if ($Step -eq 'PrivateFailure') {
    Invoke-ArcCheck $evidence $pilot 'N01' {
        Invoke-Guest $pilot {
            param($his)
            $ErrorActionPreference = 'Stop'
            function Test-HttpsPort($ip) { Test-NetConnection $ip -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue }
            $public = @((Resolve-DnsName 'login.microsoftonline.com' -DnsOnly -Type A).IPAddress | Where-Object { $_ })
            if (-not $public -or $his -in $public) { throw 'Invalid Entra or Arc resolution.' }
            $before = Test-HttpsPort $public[0]
            if (-not $before) { throw 'Entra baseline failed.' }
            $block = New-NetFirewallRule -Name "CSC-Entra-$([guid]::NewGuid())" -DisplayName 'CSC temporary Entra experiment' `
                -Direction Outbound -Protocol TCP -RemoteAddress $public -RemotePort 443 -Action Block
            try {
                $during = Test-HttpsPort $public[0]
                $private = Test-HttpsPort $his
            }
            finally { $block | Remove-NetFirewallRule }
            $after = Test-HttpsPort $public[0]
            if ($during -or -not $private -or -not $after) { throw "Entra TCP $before/$during/$after; HIS $private." }
            @{ Before = $before; During = $during; After = $after; PrivateDuring = $private; EntraIPs = $public; ArcIP = $his }
        } -Arguments @($config.PrivateDns['gbl.his.arc.azure.com'])
    }
    Invoke-ArcCheck $evidence $pilot 'N02' {
        Invoke-Guest $pilot {
            param($expected)
            $ErrorActionPreference = 'Stop'
            $name = 'gbl.his.arc.azure.com'
            function Resolve-His {
                Clear-DnsClientCache
                (Resolve-DnsName $name -Type A -DnsOnly -QuickTimeout -NoHostsFile).IPAddress | Where-Object { $_ }
            }
            $before = Resolve-His
            if ($before -ne $expected -or (Get-DnsClientNrptRule | Where-Object Namespace -contains $name)) { throw 'Unexpected initial DNS state.' }
            $rule = Add-DnsClientNrptRule -Namespace $name -NameServers '127.0.0.1' -Comment 'CSC pilot DNS experiment' -PassThru
            try {
                try { $during = Resolve-His }
                catch [ComponentModel.Win32Exception] { $during = $_.Exception.Message }
            }
            finally { Remove-DnsClientNrptRule -Name $rule.Name -Force }
            $after = Resolve-His
            if (-not $during -or $during -eq $expected -or $after -ne $expected) { throw "HIS resolution $before/$during/$after." }
            @{ Name = $name; Before = $before; During = $during; After = $after }
        } -Arguments @($config.PrivateDns['gbl.his.arc.azure.com'])
    }
}
