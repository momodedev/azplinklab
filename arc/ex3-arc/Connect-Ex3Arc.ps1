# Invoked through Invoke-Ex3ArcHost.ps1 on m2.
# Installs and validates the Azure Connected Machine Agent over Private Link and connects LAB-W16-02 to Azure Arc.

$baselineFile = "$labRoot\before-$guestName.json"
if (-not (Test-Path -LiteralPath $baselineFile)) {
    throw "Missing pre-Arc WSUS baseline $baselineFile; run Preflight or Edition first."
}

$verifyPrivateNetwork = {
    param($dnsMap)
    $ErrorActionPreference = 'Stop'
    $resolved = [ordered]@{}
    foreach ($entry in $dnsMap.GetEnumerator()) {
        $ips = @((Resolve-DnsName $entry.Key -Type A -DnsOnly).IPAddress | Where-Object { $_ })
        if ($ips.Count -ne 1 -or $ips[0] -ne $entry.Value) {
            throw "Private Link DNS mismatch for $($entry.Key): expected $($entry.Value), found '$($ips -join ',')'."
        }
        if (-not (Test-NetConnection $entry.Key -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            throw "Private Link endpoint $($entry.Key) ($($entry.Value):443) is unreachable."
        }
        $resolved[$entry.Key] = $ips[0]
    }
    foreach ($pub in 'login.microsoftonline.com','management.azure.com') {
        if (-not (Test-NetConnection $pub -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            throw "Required Azure endpoint ${pub}:443 is unreachable."
        }
    }
    foreach ($port in 80,443) {
        if (-not (Test-NetConnection 'www.microsoft.com' -Port $port -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            throw "Microsoft PKI endpoint www.microsoft.com:$port is unreachable."
        }
    }
    $resolved
}

$installAgentBlock = {
    param($region, $hasPls, $minVer)
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
    $installedNow = $false
    if (-not (Test-Path -LiteralPath $exe)) {
        $msi = Join-Path $env:SystemRoot ("Temp\AzureConnectedMachineAgent-" + [guid]::NewGuid().ToString('N') + '.msi')
        try {
            Invoke-WebRequest -Uri 'https://aka.ms/AzureConnectedMachineAgent' -UseBasicParsing -OutFile $msi -TimeoutSec 300
            $sig = Get-AuthenticodeSignature -FilePath $msi
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation,') {
                throw "Untrusted Azure Connected Machine Agent MSI signature: $($sig.Status) ($($sig.SignerCertificate.Subject))"
            }
            $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', $msi, '/qn', '/norestart') -Wait -PassThru
            if ($proc.ExitCode -ne 0) {
                throw "AzureConnectedMachineAgent.msi exit code $($proc.ExitCode) (3010 requires guest reboot)."
            }
            $installedNow = $true
        }
        finally {
            if (Test-Path -LiteralPath $msi) { Remove-Item -LiteralPath $msi -Force }
        }
    }
    $verRaw = & $exe version
    if ($LASTEXITCODE -or "$verRaw" -notmatch '\d+\.\d+(\.\d+){0,2}') {
        throw "Cannot parse azcmagent version output: $verRaw"
    }
    $ver = $Matches[0]
    if ([version]$ver -lt [version]$minVer) {
        throw "Insufficient azcmagent version $ver; require $minVer or newer."
    }
    $checkArgs = @('check', '--location', $region)
    if ($hasPls) { $checkArgs += '--enable-pls-check' }
    $checkOut = & $exe @checkArgs
    if ($LASTEXITCODE -ne 0) {
        throw "azcmagent network check failed ($LASTEXITCODE): $($checkOut -join "`n")"
    }
    $showRaw = & $exe show --json
    if ($LASTEXITCODE -ne 0) { throw 'azcmagent show --json failed.' }
    $state = ($showRaw -join "`n") | ConvertFrom-Json
    @{
        InstalledNow = $installedNow
        Version = $ver
        Check = @($checkOut | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        State = $state
    }
}

Invoke-Ex3Check $evidence $guestName $Step {
    $privateDns = Invoke-Ex3Guest $guestName $verifyPrivateNetwork -Arguments @($config.PrivateDns)
    $agentPrep = Invoke-Ex3Guest $guestName $installAgentBlock -Arguments @($config.Region, [bool]$config.PrivateLinkScope, $config.MinAgentVersion)

    if ($Step -eq 'Agent') {
        Write-Host "$guestName agent $($agentPrep.Version) verified over Private Link (InstalledNow=$($agentPrep.InstalledNow))."
        return @{
            InstalledNow = $agentPrep.InstalledNow
            Version = $agentPrep.Version
            Status = $agentPrep.State.status
            PrivateDns = $privateDns
            Check = $agentPrep.Check
        }
    }

    $current = $agentPrep.State
    $id = $current.resourceId
    if (-not $id -and $current.subscriptionId -and $current.resourceGroup -and $current.resourceName) {
        $id = "/subscriptions/$($current.subscriptionId)/resourceGroups/$($current.resourceGroup)/providers/Microsoft.HybridCompute/machines/$($current.resourceName)"
    }
    $normalized = @{
        status = $current.status
        resourceId = $id
        subscriptionId = $current.subscriptionId
        location = $current.location
        tenantId = $current.tenantId
        version = $agentPrep.Version
    }
    $onboardAction = Get-Ex3OnboardingAction $normalized $config $guestName
    $tagArg = Format-Ex3TagArgument $config.Tags

    if ($onboardAction -eq 'Connect') {
        Invoke-Ex3Guest $guestName {
            param($c, $tags, $tokenPlain, $spId, $spSecret, $deviceCode)
            $ErrorActionPreference = 'Stop'
            $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
            $cfgFile = Join-Path $env:SystemRoot ("Temp\azcmagent-auth-" + [guid]::NewGuid().ToString('N') + '.json')
            try {
                $connectArgs = @(
                    'connect',
                    '--subscription-id', $c.Subscription,
                    '--resource-group', $c.ResourceGroup,
                    '--tenant-id', $c.TenantId,
                    '--location', $c.Region,
                    '--resource-name', $env:COMPUTERNAME,
                    '--cloud', $c.Cloud,
                    '--enable-automatic-upgrade'
                )
                if ($c.PrivateLinkScope) { $connectArgs += @('--private-link-scope', $c.PrivateLinkScope) }
                if ($tags) { $connectArgs += @('--tags', $tags) }

                if ($deviceCode) {
                    $connectArgs += '--use-device-code'
                }
                else {
                    New-Item -Path $cfgFile -ItemType File -Force | Out-Null
                    & icacls.exe $cfgFile /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' 'NT SERVICE\himds:R' | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw 'Failed to restrict permissions on temporary azcmagent config file.' }
                    $authObj = if ($tokenPlain) {
                        @{ 'access-token' = $tokenPlain }
                    }
                    else {
                        @{
                            'service-principal-id' = $spId
                            'service-principal-secret' = [pscredential]::new('sp', $spSecret).GetNetworkCredential().Password
                        }
                    }
                    try {
                        # azcmagent rejects UTF-8 BOM (AZCM0019); write BOM-free UTF-8.
                        [IO.File]::WriteAllText($cfgFile, ($authObj | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
                    }
                    finally {
                        $authObj.Clear()
                        $tokenPlain = $null
                    }
                    $connectArgs += @('--config', $cfgFile)
                }

                $out = & $exe @connectArgs 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw "azcmagent connect failed (exit $LASTEXITCODE): $($out -join "`n")"
                }
                $out | ForEach-Object { Write-Host $_ }
            }
            finally {
                if (Test-Path -LiteralPath $cfgFile) {
                    [IO.File]::WriteAllBytes($cfgFile, [byte[]]@())
                    Remove-Item -LiteralPath $cfgFile -Force
                }
            }
        } -Arguments @($config, $tagArg, $AccessToken, $(if ($ServicePrincipalId) { $ServicePrincipalId.ToString() } else { '' }), $ServicePrincipalSecret, [bool]$UseDeviceCode)
        $AccessToken = $null
    }

    $connected = Get-Ex3GuestArcStatus $guestName
    $esuProbe = {
        $ErrorActionPreference = 'Stop'
        $lines = & "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe" show
        if ($LASTEXITCODE) { throw "azcmagent show failed ($LASTEXITCODE)." }
        $text = $lines -join "`n"
        $status = if ($text -match 'Extended Security Updates\s+Status\s*:\s*(\S+)') { $Matches[1] } else { 'Unknown' }
        $reason = if ($text -match 'Ineligibility Reason\s*:\s*(\S+)') { $Matches[1] } else { '' }
        @{ Status = $status; Reason = $reason }
    }
    $until = [datetime]::UtcNow.AddMinutes(10)
    $esuInfo = $null
    do {
        $esuInfo = Invoke-Ex3Guest $guestName $esuProbe
        if ($esuInfo.Status -in 'Inactive','Active') { break }
        Start-Sleep -Seconds 30
    } until ([datetime]::UtcNow -gt $until)

    $beforePolicy = Get-Content -LiteralPath $baselineFile -Raw | ConvertFrom-Json
    $currentPolicy = Invoke-Ex3Guest $guestName {
        $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $wu = Get-ItemProperty $p
        $au = Get-ItemProperty "$p\AU"
        @{
            WUServer = $wu.WUServer
            WUStatusServer = $wu.WUStatusServer
            UseWUServer = $au.UseWUServer
            AUOptions = $au.AUOptions
            NoAutoUpdate = $au.NoAutoUpdate
            NoAutoRebootWithLoggedOnUsers = $au.NoAutoRebootWithLoggedOnUsers
        }
    }
    Assert-Ex3WsusPolicy $currentPolicy $config.WsusUrl $beforePolicy

    Write-Host "$guestName Arc $($connected.status) ($($connected.version));OnboardingAction=$onboardAction; ESU=$($esuInfo.Status) $($esuInfo.Reason)"
    @{
        OnboardingAction = $onboardAction
        InstalledNow = $agentPrep.InstalledNow
        Arc = @{
            Status = $connected.status
            ResourceId = $connected.resourceId
            Version = $connected.version
            Location = $connected.location
            LastHeartbeat = $connected.lastHeartbeat
        }
        PrivateDns = $privateDns
        ESU = $esuInfo.Status
        IneligibilityReason = $esuInfo.Reason
        WsusPolicyIntact = $true
        Pending = $esuInfo.Status -notin 'Inactive','Active'
    }
}
