# Run through Invoke-ArcLab.ps1 on m2.
$forest = "$root\forest-created"
$domainAdmin = Get-GuestCredential $dc -Domain
if (-not $ExcludedOnly -and -not (Test-Path -LiteralPath $forest)) {
    $dsrm = Get-GuestCredential 'DSRM' -Create
    $boot = Invoke-Guest $dc {
        param($domain,$netbios,$password)
        $ErrorActionPreference = 'Stop'
        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Refusing to promote a domain member.' }
        $features = Install-WindowsFeature AD-Domain-Services,DNS,GPMC -IncludeManagementTools
        if (-not $features.Success) { throw 'AD DS, DNS or GPMC installation failed.' }
        Install-ADDSForest -DomainName $domain -DomainNetbiosName $netbios -InstallDns -SafeModeAdministratorPassword $password `
            -NoRebootOnCompletion -Force -Confirm:$false | Out-Null
        & shutdown.exe /r /t 15 /d p:2:4 | Out-Null
        if ($LASTEXITCODE) { throw 'Could not schedule DC restart.' }
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    } -LocalDC -Arguments @($config.Domain,$config.NetBIOS,$dsrm.Password)
    New-Item -ItemType File -Path $forest | Out-Null
    Start-Sleep 25
    Wait-Guest $dc -After $boot
}
if (-not $ExcludedOnly) {
    Invoke-ArcCheck $evidence $dc 'Forest' {
        Invoke-Guest $dc {
            param($domain,$forwarder)
            $ErrorActionPreference = 'Stop'
            $limit = (Get-Date).AddMinutes(8)
            while ((Get-Service ADWS).Status -ne 'Running' -or -not (Get-SmbShare | Where-Object Name -eq SYSVOL)) {
                if ((Get-Date) -gt $limit) { throw 'AD Web Services or SYSVOL not ready.' }
                Start-Sleep 10
            }
            $ad = Get-ADDomain
            if ($ad.DNSRoot -ne $domain) { throw "Wrong forest: $($ad.DNSRoot)" }
            Set-DnsServerForwarder -IPAddress $forwarder -UseRootHint $false
            $parent = $ad.DistinguishedName
            foreach ($ou in 'CSC-LAB','Arc-Pilot','Arc-Wave1','Arc-Excluded') {
                if (-not (Get-ADOrganizationalUnit -SearchBase $parent -SearchScope OneLevel -Filter "Name -eq '$ou'")) {
                    New-ADOrganizationalUnit -Name $ou -Path $parent
                }
                if ($ou -eq 'CSC-LAB') { $parent = "OU=$ou,$parent" }
            }
            $answers = Resolve-DnsName login.microsoftonline.com -Type A -DnsOnly
            @{ Forest = $ad.DNSRoot; Forwarder = $forwarder; Entra = $answers.IPAddress; OU = $parent }
        } -Arguments @($config.Domain,$config.Forwarder)
    }
}
$base = 'OU=CSC-LAB,DC=' + ($config.Domain -replace '\.',',DC=')
foreach ($guest in $plan.Guests | Where-Object Role -ne DC) {
    $name = $guest.Name
    $ou = switch ($guest.Role) {
        'WSUS' { $base }
        'Wave' { "OU=Arc-Excluded,$base" }
        default { "OU=Arc-Pilot,$base" }
    }
    Invoke-ArcCheck $evidence $name 'Domain' {
        $boot = Invoke-Guest $name {
            param($domain,$ou,$admin)
            $ErrorActionPreference = 'Stop'
            $sys = Get-CimInstance Win32_ComputerSystem
            if ($sys.PartOfDomain) {
                if ($sys.Domain -ne $domain) { throw "Already joined to $($sys.Domain)." }
                return
            }
            Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV -DnsOnly | Out-Null
            Add-Computer -DomainName $domain -OUPath $ou -Credential $admin -Force
            & shutdown.exe /r /t 15 /d p:2:4 | Out-Null
            if ($LASTEXITCODE) { throw 'Could not schedule member restart.' }
            (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        } -Arguments @($config.Domain,$ou,$domainAdmin)
        if ($boot) {
            Start-Sleep 25
            Wait-Guest $name -After $boot
        }
        $dn = Invoke-Guest $dc { param($n) (Get-ADComputer -Identity $n -ErrorAction Stop).DistinguishedName } -Arguments @($name)
        $rolledOut = $name -eq $wave -and $dn -eq "CN=$name,OU=Arc-Wave1,$base"
        if ($dn -ne "CN=$name,$ou" -and ($ExcludedOnly -or -not $rolledOut)) { throw "Unexpected OU: $dn" }
        Invoke-Guest $name {
            param($domain,$dn)
            $ErrorActionPreference = 'Stop'
            $found = & nltest.exe "/dsgetdc:$domain"
            if ($LASTEXITCODE -or -not (Test-ComputerSecureChannel)) { throw "Domain trust failed: $found" }
            @{ Computer = $dn; DC = $found }
        } -Arguments @($config.Domain,$dn)
    }
}
