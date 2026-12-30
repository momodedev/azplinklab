# Invoked through Invoke-Ex3ArcHost.ps1 on m2.
# Performs Preflight, full post-onboarding Verify, and WSUS Scan checks on LAB-W16-02.

if ($Step -in 'Preflight','Verify') {
    Invoke-Ex3Check $evidence $guestName $Step {
        $adInfo = Invoke-Ex3Guest $config.DcName {
            param($domain, $computer)
            $ErrorActionPreference = 'Stop'
            $ad = Get-ADDomain
            if ($ad.DNSRoot -ne $domain) { throw "Unexpected AD domain: $($ad.DNSRoot)" }
            $comp = Get-ADComputer -Identity $computer -Properties OperatingSystem
            @{
                Domain = $ad.DNSRoot
                DistinguishedName = $comp.DistinguishedName
                OperatingSystem = $comp.OperatingSystem
            }
        } -Arguments @($config.Domain, $guestName) -DomainDC

        $state = Invoke-Ex3Guest $guestName {
            param($expectedName, $expectedIp, $domain, $dcIp, $wsusIp, $dnsMap, $requireConverted)
            $ErrorActionPreference = 'Stop'
            $sys = Get-CimInstance Win32_ComputerSystem
            if ($env:COMPUTERNAME -ne $expectedName -or -not $sys.PartOfDomain -or $sys.Domain -ne $domain) {
                throw "Domain or computer identity mismatch on $env:COMPUTERNAME ($($sys.Domain))."
            }
            if (-not (Test-ComputerSecureChannel)) { throw 'Domain secure channel check failed.' }
            $ip = Get-NetIPAddress -IPAddress $expectedIp -AddressFamily IPv4
            if ($ip.AddressState -ne 'Preferred') { throw "Static IPv4 $expectedIp is $($ip.AddressState)." }
            $dcLookup = & nltest.exe "/dsgetdc:$domain"
            if ($LASTEXITCODE -ne 0) { throw "nltest dsgetdc failed: $dcLookup" }

            $dnsChecks = [ordered]@{}
            foreach ($hostTarget in "LAB-DC01.$domain", "LAB-WSUS01.$domain", 'login.microsoftonline.com', 'management.azure.com') {
                $ips = @((Resolve-DnsName $hostTarget -Type A -DnsOnly).IPAddress | Where-Object { $_ })
                if (-not $ips -or ($hostTarget -like 'LAB-DC01.*' -and $ips -notcontains $dcIp) -or ($hostTarget -like 'LAB-WSUS01.*' -and $ips -notcontains $wsusIp)) {
                    throw "Unexpected DNS resolution for ${hostTarget}: $($ips -join ',')"
                }
                $dnsChecks[$hostTarget] = $ips
                if ($hostTarget -notlike 'LAB-*' -and -not (Test-NetConnection $hostTarget -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
                    throw "HTTPS TCP 443 unreachable for $hostTarget."
                }
            }
            $plsDns = [ordered]@{}
            foreach ($entry in $dnsMap.GetEnumerator()) {
                $ips = @((Resolve-DnsName $entry.Key -Type A -DnsOnly).IPAddress | Where-Object { $_ })
                if ($ips.Count -ne 1 -or $ips[0] -ne $entry.Value) {
                    throw "Private Link DNS mismatch for $($entry.Key): expected $($entry.Value), got '$($ips -join ',')'."
                }
                if (-not (Test-NetConnection $entry.Key -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
                    throw "Private Link TCP 443 unreachable for $($entry.Key) ($($entry.Value))."
                }
                $plsDns[$entry.Key] = $ips[0]
            }
            foreach ($port in 80,443) {
                if (-not (Test-NetConnection 'www.microsoft.com' -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue)) {
                    throw "PKI endpoint www.microsoft.com:$port unreachable."
                }
            }

            $imdsReachable = $false
            try {
                $null = Invoke-WebRequest -UseBasicParsing -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/instance?api-version=2021-02-01' -TimeoutSec 4
                $imdsReachable = $true
            }
            catch { $imdsReachable = $false }
            if ($imdsReachable) {
                throw 'Azure host IMDS (169.254.169.254) is unexpectedly reachable from inside the nested guest.'
            }

            $gp = & gpupdate.exe /target:computer /force /wait:180
            if ($LASTEXITCODE -ne 0) { throw "gpupdate failed: $gp" }
            $rsop = @(Get-CimInstance -Namespace 'root\RSOP\Computer' -ClassName RSOP_GPO |
                Where-Object { $_.enabled -and $_.filterAllowed -and -not $_.accessDenied } | ForEach-Object Name)
            if ($rsop -notcontains 'CSC-ArcLab WSUS clients') {
                throw "WSUS GPO 'CSC-ArcLab WSUS clients' missing from RSoP: $($rsop -join '; ')"
            }
            $wuPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            $wu = Get-ItemProperty $wuPath
            $au = Get-ItemProperty "$wuPath\AU"
            $policy = @{
                WUServer = $wu.WUServer
                WUStatusServer = $wu.WUStatusServer
                UseWUServer = $au.UseWUServer
                AUOptions = $au.AUOptions
                NoAutoUpdate = $au.NoAutoUpdate
                NoAutoRebootWithLoggedOnUsers = $au.NoAutoRebootWithLoggedOnUsers
            }
            if (-not (Test-NetConnection "LAB-WSUS01.$domain" -Port 8530 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
                throw 'WSUS TCP 8530 unreachable.'
            }

            $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $os = Get-CimInstance Win32_OperatingSystem
            $lic = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon=FALSE")
            if ($lic.Count -ne 1) { throw "Expected 1 Windows base license; found $($lic.Count)." }
            $rebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
            $wlms = [bool](Get-Service WLMS -ErrorAction SilentlyContinue)
            $checkHealth = ''
            if ($requireConverted) {
                if ($cv.EditionID -ne 'ServerDatacenter' -or $os.OperatingSystemSKU -ne 8 -or $rebootPending -or $wlms) {
                    throw "Verify requires converted Datacenter SKU 8 without pending reboot or WLMS; found Edition=$($cv.EditionID) SKU=$($os.OperatingSystemSKU) RebootPending=$rebootPending WLMS=$wlms."
                }
                $ch = & dism.exe /English /Online /Cleanup-Image /CheckHealth 2>&1
                if ($LASTEXITCODE -ne 0) { throw "DISM CheckHealth failed ($LASTEXITCODE): $($ch -join ' ')" }
                $checkHealth = (($ch | Where-Object { $_ -match 'corruption|repairable' }) -join ' ').Trim()
            }

            $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
            $agentPresent = Test-Path -LiteralPath $exe
            $esuLocal = $null
            $services = $null
            if ($requireConverted) {
                if (-not $agentPresent) { throw 'Verify requires Azure Connected Machine Agent installed.' }
                $services = [ordered]@{}
                foreach ($svcName in 'himds','arcproxy','extensionservice','gcarcservice') {
                    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                    $services[$svcName] = if ($svc) { $svc.Status.ToString() } else { 'Missing' }
                    if (-not $svc -or $svc.Status -ne 'Running') {
                        throw "Required Azure Arc service '$svcName' is '$($services[$svcName])'."
                    }
                }
                $showText = (& $exe show) -join "`n"
                $esuStatus = if ($showText -match 'Extended Security Updates\s+Status\s*:\s*(\S+)') { $Matches[1] } else { 'Unknown' }
                $esuReason = if ($showText -match 'Ineligibility Reason\s*:\s*(\S+)') { $Matches[1] } else { '' }
                if ($esuStatus -notin 'Inactive','Active' -or $esuReason -match 'InvalidProductType') {
                    throw "Guest azcmagent ESU check failed: Status='$esuStatus' Reason='$esuReason'."
                }
                $esuLocal = @{ Status = $esuStatus; IneligibilityReason = $esuReason }
            }

            @{
                Computer = $env:COMPUTERNAME
                Domain = $sys.Domain
                IP = $ip.IPAddress
                ProductName = $cv.ProductName
                Edition = $cv.EditionID
                Build = "$($cv.CurrentBuild).$($cv.UBR)"
                SKU = $os.OperatingSystemSKU
                LicenseChannel = $lic[0].ProductKeyChannel
                LicenseStatus = $lic[0].LicenseStatus
                RebootPending = $rebootPending
                WLMS = $wlms
                CheckHealth = $checkHealth
                ImdsIsolated = -not $imdsReachable
                RSoP = $rsop
                Policy = $policy
                PrivateDns = $plsDns
                AgentPresent = $agentPresent
                ArcServices = $services
                LocalEsu = $esuLocal
            }
        } -Arguments @($guestName, $plan.GuestIP, $config.Domain, $plan.DcIP, $plan.WsusIP, $config.PrivateDns, ($Step -eq 'Verify'))

        $baselineFile = "$labRoot\before-$guestName.json"
        if ($Step -eq 'Preflight') {
            $existingBase = if (Test-Path -LiteralPath $baselineFile) { Get-Content -LiteralPath $baselineFile -Raw | ConvertFrom-Json } else { $null }
            Assert-Ex3WsusPolicy $state.Policy $config.WsusUrl $existingBase
            if (-not $existingBase) {
                $state.Policy | ConvertTo-Json | Set-Content -LiteralPath $baselineFile -Encoding UTF8
            }
        }
        else {
            if (-not (Test-Path -LiteralPath $baselineFile)) { throw "Missing baseline file $baselineFile." }
            $before = Get-Content -LiteralPath $baselineFile -Raw | ConvertFrom-Json
            Assert-Ex3WsusPolicy $state.Policy $config.WsusUrl $before
            $state.Arc = Get-Ex3GuestArcStatus $guestName
        }

        $state.AD = $adInfo
        $state.HostDiskFreeGB = $freeDiskGB
        Write-Host "$guestName $Step PASS: Edition=$($state.Edition) SKU=$($state.SKU) AgentPresent=$($state.AgentPresent) LocalESU=$(if ($state.LocalEsu) { $state.LocalEsu.Status } else { 'N/A' })"
        $state
    }
    return
}

if ($Step -eq 'Scan') {
    Invoke-Ex3Check $evidence $guestName 'Scan' {
        $scan = Invoke-Ex3Guest $guestName {
            param($url)
            $ErrorActionPreference = 'Stop'
            $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            if ((Get-ItemProperty $key).WUServer -ne $url -or (Get-ItemProperty "$key\AU").UseWUServer -ne 1) {
                throw 'Guest is not configured to use the lab WSUS server.'
            }
            $session = New-Object -ComObject Microsoft.Update.Session
            $search = $session.CreateUpdateSearcher()
            $search.ServerSelection = 1
            $found = $search.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            if ($found.ResultCode -ne 2) { throw "WSUS update search failed with ResultCode $($found.ResultCode)." }
            (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow()
            & wuauclt.exe /reportnow
            @{
                Source = $url
                ApplicableCount = $found.Updates.Count
                SampleTitles = @($found.Updates | Select-Object -First 5 | ForEach-Object Title)
            }
        } -Arguments @($config.WsusUrl)

        $wsusTarget = Invoke-Ex3Guest $config.WsusName {
            param($fqdn)
            $ErrorActionPreference = 'Stop'
            $srv = Get-WsusServer
            $client = $srv.GetComputerTargets() | Where-Object FullDomainName -ieq $fqdn | Select-Object -First 1
            if (-not $client) { throw "WSUS computer target '$fqdn' not registered on LAB-WSUS01." }
            @{
                FullDomainName = $client.FullDomainName
                LastReportedStatusUtc = $client.LastReportedStatusTime.ToUniversalTime().ToString('o')
                LastSyncResult = $client.LastSyncResult.ToString()
            }
        } -Arguments @("$guestName.$($config.Domain)")

        Write-Host "$guestName WSUS Scan PASS: Applicable=$($scan.ApplicableCount), LastReport=$($wsusTarget.LastReportedStatusUtc), Result=$($wsusTarget.LastSyncResult)"
        @{
            Scan = $scan
            WsusTarget = $wsusTarget
        }
    }
    return
}
