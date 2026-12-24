# Pilot and Gpo are interactive host steps; never send the onboarding credential via Run Command.
$second = 'LAB-W16-02'
$gpoFile = "$root\onboarding-gpo.txt"
$downloadAgent = {
    param($path)
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri 'https://aka.ms/AzureConnectedMachineAgent' -UseBasicParsing -OutFile $path -TimeoutSec 300
    $signature = Get-AuthenticodeSignature -FilePath $path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'CN=Microsoft Corporation,') {
        throw "Untrusted Azure agent installer: $($signature.Status)"
    }
}
if ($Step -in 'Agent','Pilot') {
    if (-not (Test-Path -LiteralPath "$root\before-$pilot.json")) { throw 'Capture Baseline before installing Arc.' }
    Invoke-ArcCheck $evidence $pilot $Step {
        $msi = 'C:\Windows\Temp\AzureConnectedMachineAgent.msi'
        $installed = Invoke-Guest $pilot { Test-Path "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe" }
        if (-not $installed) { Invoke-Guest $pilot $downloadAgent -Arguments @($msi) }
        Invoke-Guest $pilot {
            param($path,$c,$step)
            $ErrorActionPreference = 'Stop'
            $exe = "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"
            if (-not (Test-Path -LiteralPath $exe)) {
                $install = Start-Process msiexec.exe -ArgumentList @('/i',$path,'/qn','/norestart') -Wait -PassThru
                if ($install.ExitCode) { throw "Agent installer exit $($install.ExitCode); 3010 requires a guest reboot." }
            }
            $check = @('check','--location',$c.Region)
            $connect = @('connect','--use-device-code','--subscription-id',$c.Subscription,'--resource-group',$c.ResourceGroup,
                '--tenant-id',$c.TenantId,'--location',$c.Region,'--resource-name',$env:COMPUTERNAME)
            if ($c.PrivateLinkScope) {
                $check += '--enable-pls-check'
                $connect += @('--private-link-scope',$c.PrivateLinkScope)
            }
            $network = & $exe @check
            if ($LASTEXITCODE) { throw "Agent connectivity check failed. $network" }
            $version = & $exe version
            if ($LASTEXITCODE -or "$version" -notmatch '\d+\.\d+(\.\d+){0,2}' -or [version]$Matches[0] -lt [version]'1.62') {
                throw "Insufficient Arc agent version: $version"
            }
            if ($step -eq 'Agent') {
                Write-Host "$version`n$($network -join "`n")"
                return @{ Version = $version; Network = $network }
            }
            $raw = & $exe show --json
            if ($LASTEXITCODE) { throw 'Cannot inspect existing registration.' }
            $state = ($raw -join "`n") | ConvertFrom-Json
            if ($state.status -ne 'Connected') {
                if ($state.resourceId -or $state.subscriptionId) { throw 'Existing Arc registration detected; check agent health instead of reconnecting.' }
                & $exe @connect | ForEach-Object { Write-Host $_ }
                if ($LASTEXITCODE) { throw "Manual Arc onboarding failed (exit $LASTEXITCODE)." }
            }
        } -Arguments @($msi,$config,$Step)
        if ($Step -eq 'Pilot') { Get-GuestArcStatus $pilot }
    }
    return
}

if ($Step -eq 'Gpo') {
    if (Test-Path -LiteralPath $gpoFile) { throw 'Onboarding GPO already provisioned. Verify before changing scope.' }
    if (-not (Test-Path -LiteralPath "$root\before-$second.json")) { throw 'Capture Baseline first.' }
    Get-GuestArcStatus $pilot | Out-Null
    Invoke-Guest $dc {
        $ErrorActionPreference = 'Stop'
        if ((Get-SmbShare | Where-Object Name -eq ArcOnboarding) -or (Test-Path 'C:\ArcOnboarding')) {
            throw 'Deployment share or folder already exists. Inspect before retrying.'
        }
        New-Item -Path 'C:\ArcOnboarding' -ItemType Directory | Out-Null
        & icacls.exe C:\ArcOnboarding /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot secure deployment directory.' }
    }
    Invoke-Guest $dc $downloadAgent -Arguments @('C:\ArcOnboarding\AzureConnectedMachineAgent.msi')
    Invoke-ArcCheck $evidence $dc 'ArcGpo' {
        $deployed = Invoke-Guest $dc {
            param($c,$clientId,$secret,$computer)
            $ErrorActionPreference = 'Stop'
            $path = 'C:\ArcOnboarding'
            $zip = 'C:\Windows\Temp\ArcGPO-1.0.11.zip'
            $unpack = 'C:\Windows\Temp\ArcGPO-' + [guid]::NewGuid()
            $url = 'https://github.com/Azure/ArcEnabledServersGroupPolicy/releases/download/1.0.11/ArcEnabledServersGroupPolicy_v1.0.11.zip'
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip -TimeoutSec 180
            if ((Get-FileHash $zip).Hash -ne 'e6f1b279474cda2e3ce1d8d52181b267a1c41163e64dd49d5cd23414b0d8c66e') { throw 'GPO package hash mismatch.' }
            Expand-Archive -LiteralPath $zip -DestinationPath $unpack
            $script = @(Get-ChildItem -LiteralPath $unpack -Filter DeployGPO.ps1 -Recurse)
            if ($script.Count -ne 1) { throw 'Unexpected GPO archive layout.' }
            $data = @{ DomainFQDN = $c.Domain; ReportServerFQDN = "$env:COMPUTERNAME.$($c.Domain)"
                ArcRemoteShare = 'ArcOnboarding'; SubscriptionId = $c.Subscription; ResourceGroup = $c.ResourceGroup
                Location = $c.Region; TenantId = $c.TenantId; ServicePrincipalClientId = $clientId }
            if ($c.PrivateLinkScope) { $data.PrivateLinkScopeId = $c.PrivateLinkScope }
            New-SmbShare -Name ArcOnboarding -Path $path -EncryptData $true -FullAccess 'BUILTIN\Administrators' `
                -ChangeAccess "$($c.NetBIOS)\$computer`$" | Out-Null
            $before = @(Get-GPO -All | Select-Object -ExpandProperty Id)
            try {
                $data.ServicePrincipalSecret = [pscredential]::new('lab',$secret).GetNetworkCredential().Password
                & $script[0].FullName @data | Out-Null
            }
            finally { $data.Remove('ServicePrincipalSecret') }
            $new = @(Get-GPO -All | Where-Object { $_.Id -notin $before -and $_.DisplayName.StartsWith('[MSFT] Azure Arc Servers Onboarding') })
            if ($new.Count -ne 1 -or -not (Test-Path "$path\AzureArcDeploy\encryptedServicePrincipalSecret") -or
                -not (Test-Path "$path\AzureArcDeploy\ArcInfo.json")) { throw 'Official GPO deployment incomplete.' }
            $id = $new[0].Id
            if ((Get-GPOReport -Guid $id -ReportType Xml) -notmatch 'Arc Agent Installation') { throw 'No onboarding task in imported GPO.' }
            Set-GPPermission -Guid $id -TargetType Group -TargetName 'Authenticated Users' -PermissionLevel GpoRead -Replace | Out-Null
            Set-GPPermission -Guid $id -TargetType Computer -TargetName $computer -PermissionLevel GpoApply | Out-Null
            $ou = "OU=Arc-Pilot,OU=CSC-LAB,$((Get-ADDomain).DistinguishedName)"
            New-GPLink -Guid $id -Target $ou -LinkEnabled Yes | Out-Null
            @{ Id = $id.ToString(); Name = $new[0].DisplayName; OU = $ou; Apply = $computer }
        } -Arguments @($config,$ClientId.ToString(),$OnboardingSecret,$second)
        if (-not $deployed.Id) { throw 'No GPO ID returned by DC.' }
        Set-Content -LiteralPath $gpoFile -Value $deployed.Id
        $deployed
    }
}
else {
    $id = [guid](Get-Content -LiteralPath $gpoFile -Raw).Trim()
    if ($Step -eq 'DisableGpo') {
        Invoke-ArcCheck $evidence $dc 'DisableGpo' {
            Invoke-Guest $dc {
                param($id)
                $ErrorActionPreference = 'Stop'
                $gpo = Get-GPO -Guid $id
                if (-not $gpo.DisplayName.StartsWith('[MSFT] Azure Arc Servers Onboarding')) { throw 'Not a lab Arc GPO.' }
                $gpo.GpoStatus = 'AllSettingsDisabled'
                if ((Get-GPO -Guid $id).GpoStatus -ne 'AllSettingsDisabled') { throw 'GPO was not disabled.' }
                Remove-SmbShare -Name ArcOnboarding -Force
                @{ GPO = $gpo.DisplayName; Status = 'Disabled'; Share = 'Removed' }
            } -Arguments @($id)
        }
        return
    }
    if ($Step -eq 'Wave') {
        Get-GuestArcStatus $second | Out-Null
        if (-not (Test-Path "$root\excluded-$id") -or -not (Test-Path "$root\before-$wave.json")) { throw 'Run Baseline and Exclude with -IncludeWave first.' }
    }
    Invoke-Guest $dc {
        param($id,$wave,$step,$netbios)
        $ErrorActionPreference = 'Stop'
        $base = "OU=CSC-LAB,$((Get-ADDomain).DistinguishedName)"
        $computer = Get-ADComputer -Identity $wave
        $gpo = Get-GPO -Guid $id
        if ($gpo.GpoStatus -ne 'AllSettingsEnabled' -or $computer.DistinguishedName -ne "CN=$wave,OU=Arc-Excluded,$base") {
            throw 'Expected enabled onboarding GPO and third guest in excluded OU.'
        }
        if ($step -eq 'Wave') {
            $target = "OU=Arc-Wave1,$base"
            Grant-SmbShareAccess -Name ArcOnboarding -AccountName "$netbios\$wave`$" -AccessRight Change -Force | Out-Null
            Set-GPPermission -Guid $id -TargetType Computer -TargetName $wave -PermissionLevel GpoApply | Out-Null
            New-GPLink -Guid $id -Target $target -LinkEnabled Yes | Out-Null
            Move-ADObject -Identity $computer.DistinguishedName -TargetPath $target
        }
    } -Arguments @($id,$wave,$Step,$config.NetBIOS)
}
$target = if ($Step -eq 'Gpo') { $second } else { $wave }
Invoke-ArcCheck $evidence $target $Step {
    $applied = Invoke-Guest $target {
        param($exclude)
        $ErrorActionPreference = 'Stop'
        $update = & gpupdate.exe /target:computer /force /wait:180
        if ($LASTEXITCODE) { throw "Policy refresh failed: $update" }
        $report = @(Get-CimInstance -Namespace 'root\RSOP\Computer' -ClassName RSOP_GPO |
            Where-Object { $_.enabled -and $_.filterAllowed -and -not $_.accessDenied } | ForEach-Object Name)
        if ($report -notcontains 'CSC-ArcLab WSUS clients') { throw 'Cannot verify computer policy scope.' }
        $task = Get-ScheduledTask | Where-Object TaskName -eq 'Arc Agent Installation'
        if ($exclude -and ($task -or "$report" -match 'Azure Arc Servers Onboarding' -or (Test-Path "$env:ProgramFiles\AzureConnectedMachineAgent\azcmagent.exe"))) {
            throw 'Excluded computer has onboarding task or agent.'
        }
        @{ GpResult = $report; Task = [bool]$task; Pending = -not $exclude }
    } -Arguments @(($Step -eq 'Exclude'))
    if ($Step -eq 'Exclude') { New-Item -Path "$root\excluded-$id" -ItemType File -Force | Out-Null }
    $applied
}
